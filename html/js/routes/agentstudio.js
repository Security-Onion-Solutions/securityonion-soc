// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

// The Agent Studio page: its header and the state its tabs (components/agentstudio-*.js)
// share through agentStudioCtx. Agent and skill rows come from the assistant client
// parameters, which the backend has already merged from built-ins and stored config.

loadPageTemplate('page-agentstudio', 'pages/agentstudio.html');

const LIMIT_DEPTH_SETTING_ID = 'soc.config.server.modules.assistant.maxDelegationDepth';
const LIMIT_TOKENS_SETTING_ID = 'soc.config.server.modules.assistant.maxSubSessionTokens';
const AUTOMATION_TICK_SETTING_ID = 'soc.config.server.modules.assistant.automationSettings.tickIntervalSeconds';
const ALERT_TRIAGE_EPOCH_SETTING_ID = 'soc.config.server.modules.assistant.automationSettings.alertTriageEpoch';
const AUTOMATION_TURN_TIMEOUT_SETTING_ID = 'soc.config.server.modules.assistant.automationSettings.turnTimeoutSeconds';

// Matches the soc_soc.yaml regex, which is stricter than the server's parse.
const ALERT_TRIAGE_EPOCH_PATTERN = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z)?$/;

const MEMORY_SETTING_IDS = {
  useMemory: 'soc.config.server.modules.assistant.useMemory',
  useMemoryScanner: 'soc.config.server.modules.assistant.useMemoryScanner',
  scanIntervalSeconds: 'soc.config.server.modules.assistant.memoryScanIntervalSeconds',
  memoryProximityThreshold: 'soc.config.server.modules.assistant.memoryProximityThreshold',
  messageProximityThreshold: 'soc.config.server.modules.assistant.messageProximityThreshold',
  maxUserMemoriesToInclude: 'soc.config.server.modules.assistant.maxUserMemoriesToInclude',
  maxGlobalMemoriesToInclude: 'soc.config.server.modules.assistant.maxGlobalMemoriesToInclude',
  maxUserMemoriesToReconcile: 'soc.config.server.modules.assistant.maxUserMemoriesToReconcile',
  maxGlobalMemoriesToReconcile: 'soc.config.server.modules.assistant.maxGlobalMemoriesToReconcile',
  memoryExtractBatchSize: 'soc.config.server.modules.assistant.memoryExtractBatchSize',
  maxMemoryRetries: 'soc.config.server.modules.assistant.maxMemoryRetries',
  memoryModel: 'soc.config.server.modules.assistant.memoryModel',
  embedModel: 'soc.config.server.modules.assistant.embedModel',
  reconcileModel: 'soc.config.server.modules.assistant.reconcileModel',
  memoryPersona: 'soc.config.server.modules.assistant.memoryPersona',
  reconcilePersona: 'soc.config.server.modules.assistant.reconcilePersona',
  dontScanBefore: 'soc.config.server.modules.assistant.dontScanBefore',
};

// Custom automations are unsupported for now; the API still accepts them.
const AUTOMATIONS_READ_ONLY = true;

routes.push({ path: '/agentstudio', name: 'agentstudio', component: {
  template: '#page-agentstudio',
  provide() { return { agentStudioCtx: this }; },
  data() { return {
    i18n: this.$root.i18n,
    tab: 'agents',

    paramsLoaded: false,
    assistantEnabled: false,
    agentic: false,

    scanHistoricalDialog: false,

    automationsReadOnly: AUTOMATIONS_READ_ONLY,

    confirmDeleteDialog: false,
    // { kind: 'agent' | 'skill' | 'automation', item, remove }
    deleteTarget: null,

    memoryEnabled: false,
    // The Memories tab's filter, which sits in the page header.
    memoryScope: 'all',
    memorySearch: '',
    // Memories awaiting re-embedding; pushed by the server as the pass progresses.
    staleMemoryCount: 0,
    showPersonaDialog: false,

    // Global delegation guardrails, edited in the Options dialog. saved* is the
    // last-known server value, so Save stays disabled until something changes.
    showOptionsDialog: false,
    maxDelegationDepth: 0,
    maxSubSessionTokens: 0,
    savedMaxDelegationDepth: 0,
    savedMaxSubSessionTokens: 0,
    automationTickSeconds: 0,
    alertTriageEpoch: '',
    automationTurnTimeoutSeconds: 0,
    savedAutomationTickSeconds: 0,
    savedAlertTriageEpoch: '',
    savedAutomationTurnTimeoutSeconds: 0,
    // Null until validated, which Save treats as valid.
    optionsFormValid: null,
    optionRules: {
      nonNegative: [this.$root.validators.number, this.$root.validators.minValue(0)],
      positive: [this.$root.validators.number, this.$root.validators.minValue(1)],
      fraction: [this.$root.validators.minValue(0), this.$root.validators.maxValue(1)],
    },
    memoryOptions: {},
    savedMemoryOptions: {},

    itemsPerPage: 10,
    itemsPerPageOptions: [10, 50, 250, 1000],

    automationKinds: [],

    scopeFilterItems: [
      { title: this.$root.i18n.all, value: 'all' },
      { title: this.$root.i18n.agentStudioMemoryScopeUser, value: 'self' },
      { title: this.$root.i18n.agentStudioMemoryScopeGlobal, value: 'global' },
    ],

    models: [],
    adapters: [],
    skills: [],
    agents: [],
    // Tool names an admin-created skill may grant, from assistant.availableTools.
    tools: [],
  }},
  watch: {
    '$route': 'reload',
    'itemsPerPage': 'saveLocalSettings',
  },
  mounted() {
    this.reload();
    this.$root.subscribe('assistant:agentic', this.onAgenticUpdate);
  },
  beforeUnmount() {
    this.$root.unsubscribe('assistant:agentic', this.onAgenticUpdate);
  },
  methods: {
    reload() {
      this.$root.startLoading();
      this.$root.loadParameters('assistant', this.initAssistant);
    },
    initAssistant(params) {
      params = params || {};
      this.assistantEnabled = params.enabled && this.$root.isLicensed('oai');
      this.agentic = params.agentic || false;
      this.memoryEnabled = !!params.memoryEnabled;
      this.paramsLoaded = true;
      if (this.assistantEnabled && (this.agentic || (this.memoryEnabled && this.canReadMemories())) && this.$root.userHasPerm('assistant/read')) {
        this.applyParams(params);
        this.loadLocalSettings();
        if (!this.agentic) this.tab = 'memories';
        this.applyRouteQuery();
      }
      this.$root.stopLoading();
      this.$root.showAssistantFault();
    },
    // ?tab= selects a tab; with ?automation=<id> the Automations tab then opens that editor (used by Agent Monitor).
    applyRouteQuery() {
      const query = (this.$route || {}).query || {};
      if (!query.tab || !this.agentic) return;
      if (query.tab === 'automations' && !this.$root.userHasPerm('automations/read')) return;
      if (query.tab === 'memories' && !this.canReadMemories()) return;
      this.tab = query.tab;
    },
    applyParams(params) {
      this.models = (params.availableModels || []).map(m => ({
        id: m.id,
        adapter: m.adapter,
        selector: this.$root.buildModelIdentifier(m),
        displayName: m.displayName || this.$root.buildModelIdentifier(m),
        enabled: !!m.enabled,
        contextWindow: m.contextLimitLarge || m.contextLimitSmall || 0,
      }));
      this.tools = params.availableTools || [];
      this.adapters = params.availableAdapters || [];
      this.memoryEnabled = !!params.memoryEnabled;
      this.setSkills(this.skillsFromParams(params));
      this.setAgents(this.agentsFromParams(params));
      this.applyLimits(params);
      this.automationKinds = params.availableAutomationKinds || [];
    },
    // Only adopt server values while the dialog is closed, so a push mid-edit does
    // not overwrite what the admin is typing.
    applyLimits(params) {
      this.savedMaxDelegationDepth = params.maxDelegationDepth || 0;
      this.savedMaxSubSessionTokens = params.maxSubSessionTokens || 0;
      this.savedAutomationTickSeconds = params.automationTickIntervalSeconds || 0;
      this.savedAlertTriageEpoch = params.alertTriageEpoch || '';
      this.savedAutomationTurnTimeoutSeconds = params.automationTurnTimeoutSeconds || 0;
      this.savedMemoryOptions = Object.assign({}, params.memoryParams || {});
      this.staleMemoryCount = (params.memoryParams || {}).staleMemoryCount || 0;
      if (!this.showOptionsDialog) {
        this.resetOptions();
      }
    },
    resetOptions() {
      this.maxDelegationDepth = this.savedMaxDelegationDepth;
      this.maxSubSessionTokens = this.savedMaxSubSessionTokens;
      this.automationTickSeconds = this.savedAutomationTickSeconds;
      this.alertTriageEpoch = this.savedAlertTriageEpoch;
      this.automationTurnTimeoutSeconds = this.savedAutomationTurnTimeoutSeconds;
      this.memoryOptions = Object.assign({}, this.savedMemoryOptions);
    },
    // The server pushes agentic changes over the websocket, so a save just waits for
    // that push to land in $root.parameters before rebuilding the rows from it.
    onAgenticUpdate() {
      this.applyParams((this.$root.parameters || {}).assistant || {});
    },
    saveSetting(name, value, defaultValue = null) {
      var item = 'settings.agentstudio.' + name;
      if (defaultValue == null || value != defaultValue) {
        localStorage[item] = value;
      } else {
        localStorage.removeItem(item);
      }
    },
    saveLocalSettings() {
      this.saveSetting('itemsPerPage', this.itemsPerPage, 10);
    },
    loadLocalSettings() {
      if (localStorage['settings.agentstudio.itemsPerPage']) this.itemsPerPage = parseInt(localStorage['settings.agentstudio.itemsPerPage']);
    },
    agentsFromParams(params) {
      const mapping = params.agentMapping || {};
      return (params.availableAgents || []).map(a => {
        const selector = mapping[a.name] || '';
        const m = this.$root.resolveMappedModel(this.models, selector);
        return {
          id: a.name,
          name: a.name,
          isSystem: !!a.isSystem,
          enabled: !!a.enabled,
          isOrchestrator: !!a.isOrchestrator,
          // Display name of the resolved model; an unresolvable selector is shown as-is.
          model: m ? m.displayName : selector,
          modelSelector: selector,
          provider: m ? m.adapter : '',
          description: a.agentDescription || '',
          allowedSkills: a.allowedSkills || [],
          canDelegateTo: a.canDelegateTo || [],
          persona: a.personaAddendum || '',
          maxConcurrentInstances: a.maxConcurrentInstances || 0,
        };
      });
    },
    skillsFromParams(params) {
      return (params.availableSkills || []).map(s => ({
        id: s.name,
        name: s.name,
        isSystem: !!s.isSystem,
        enabled: !!s.enabled,
        tools: s.tools || [],
        persona: s.personaAddendum || '',
      }));
    },
    setAgents(agents) {
      // The table shows the resolved model name, so re-derive it here: an edit only
      // changes modelSelector, and the row would otherwise keep the old display name.
      this.agents = agents.map(a => this.resolveAgentModel(a));
    },
    resolveAgentModel(agent) {
      const m = this.$root.resolveMappedModel(this.models, agent.modelSelector);
      return Object.assign({}, agent, {
        // A row's id is its stored name; after a rename the next write must address
        // the row by its new name or the server reads it as another rename.
        id: agent.name,
        model: m ? m.displayName : (agent.modelSelector || ''),
        provider: m ? m.adapter : '',
      });
    },
    setSkills(skills) {
      this.skills = skills.map(s => Object.assign({}, s, { id: s.name }));
    },
    modelItems() {
      return this.models.map(m => ({ title: m.displayName, subtitle: m.adapter, value: m.selector }));
    },
    groupModelItems(items) {
      const byAdapter = {};
      for (const item of items) {
        const adapter = item.subtitle || this.i18n.statusUnknown;
        if (!byAdapter[adapter]) byAdapter[adapter] = [];
        byAdapter[adapter].push(item);
      }

      const grouped = [];
      for (const adapter of Object.keys(byAdapter).sort()) {
        grouped.push({ header: adapter });
        grouped.push(...byAdapter[adapter]);
      }
      return grouped;
    },
    embedModelItems() {
      const capable = (this.adapters || []).filter(a => a.supportsEmbeddings).map(a => a.name);
      return this.modelItems().filter(item => capable.includes(item.subtitle));
    },
    memoryRoleResolves(field) {
      const selector = this.memoryOptions[field];
      if (!selector) return false;
      const m = this.$root.resolveMappedModel(this.models, selector);
      return !!(m && m.enabled);
    },
    memoryRoleHint(field, help) {
      return this.memoryRoleResolves(field) ? help : this.i18n.agentStudioMemoryRoleDisabled;
    },
    // Not :error, which would invalidate the form and block saving the other settings.
    memoryRoleColor(field) {
      return this.memoryRoleResolves(field) ? undefined : 'error';
    },
    showOptions() {
      this.resetOptions();
      this.showOptionsDialog = true;
    },
    dirtyMemoryOptions() {
      return Object.keys(MEMORY_SETTING_IDS)
        .filter(key => this.memoryOptions[key] !== this.savedMemoryOptions[key])
        .map(key => [MEMORY_SETTING_IDS[key], this.memoryOptions[key]]);
    },
    optionsDirty() {
      return this.maxDelegationDepth !== this.savedMaxDelegationDepth ||
        this.maxSubSessionTokens !== this.savedMaxSubSessionTokens ||
        this.automationTickSeconds !== this.savedAutomationTickSeconds ||
        this.alertTriageEpoch !== this.savedAlertTriageEpoch ||
        this.automationTurnTimeoutSeconds !== this.savedAutomationTurnTimeoutSeconds ||
        this.dirtyMemoryOptions().length > 0;
    },
    alertTriageEpochRule(value) {
      return ALERT_TRIAGE_EPOCH_PATTERN.test(value || '') || this.i18n.agentStudioAlertTriageEpochInvalid;
    },
    // These are plain scalar settings with no merge concerns, so they go straight
    // to config; saving any of them triggers a reload and a push.
    async persistOptions() {
      this.$root.startLoading();
      try {
        if (this.maxDelegationDepth !== this.savedMaxDelegationDepth) {
          await this.saveLimit(LIMIT_DEPTH_SETTING_ID, this.maxDelegationDepth);
        }
        if (this.maxSubSessionTokens !== this.savedMaxSubSessionTokens) {
          await this.saveLimit(LIMIT_TOKENS_SETTING_ID, this.maxSubSessionTokens);
        }
        if (this.automationTickSeconds !== this.savedAutomationTickSeconds) {
          await this.saveLimit(AUTOMATION_TICK_SETTING_ID, this.automationTickSeconds);
        }
        if (this.alertTriageEpoch !== this.savedAlertTriageEpoch) {
          await this.saveLimit(ALERT_TRIAGE_EPOCH_SETTING_ID, this.alertTriageEpoch);
        }
        if (this.automationTurnTimeoutSeconds !== this.savedAutomationTurnTimeoutSeconds) {
          await this.saveLimit(AUTOMATION_TURN_TIMEOUT_SETTING_ID, this.automationTurnTimeoutSeconds);
        }
        for (const [settingId, value] of this.dirtyMemoryOptions()) {
          await this.saveLimit(settingId, value);
        }
        this.savedMaxDelegationDepth = this.maxDelegationDepth;
        this.savedMaxSubSessionTokens = this.maxSubSessionTokens;
        this.savedAutomationTickSeconds = this.automationTickSeconds;
        this.savedAlertTriageEpoch = this.alertTriageEpoch;
        this.savedAutomationTurnTimeoutSeconds = this.automationTurnTimeoutSeconds;
        this.savedMemoryOptions = Object.assign({}, this.memoryOptions);
        this.showOptionsDialog = false;
      } catch (error) {
        this.$root.showError(error);
      } finally {
        this.$root.stopLoading();
      }
    },
    saveLimit(settingId, value) {
      return this.$root.papi.put('config/', {
        id: settingId,
        nodeId: '',
        value: String(value),
        syntax: '',
        note: '',
        duplicatedFromId: '',
      });
    },
    // One row per request: the server merges it into the stored set, so a stale
    // page can never revert another admin's edit to a different agent or skill.
    async saveRow(kind, name, payload) {
      this.$root.startLoading();
      let ok = false;
      try {
        await this.$root.papi.put(`assistant/${kind}/${encodeURIComponent(name)}`, payload);
        ok = true;
      } catch (error) {
        this.$root.showError(error.response?.status === 409 ? this.i18n.agentStudioDuplicateName : error);
      } finally {
        this.$root.stopLoading();
      }
      return ok;
    },
    async deleteRow(kind, name) {
      this.$root.startLoading();
      let ok = false;
      try {
        await this.$root.papi.delete(`assistant/${kind}/${encodeURIComponent(name)}`);
        ok = true;
      } catch (error) {
        this.$root.showError(error);
      } finally {
        this.$root.stopLoading();
      }
      return ok;
    },

    // Saving an agent or skill reads the stored setting first, so edits need config/read too.
    canEditConfig() {
      return this.$root.userHasPerm('config/write') && this.$root.userHasPerm('config/read');
    },
    canReadMemories() {
      return this.$root.userHasPerm('memory/read_authored') || this.$root.userHasPerm('memory/read_global') || this.$root.userHasPerm('memory/read_all');
    },
    // Mirrors the server's cleanup of a deleted agent or skill, in open agent editors
    // too so they can't save it back. Only on delete: the server repoints a rename.
    dropAgentReference(field, name) {
      if (this.$refs.agents) this.$refs.agents.dropDraftReference(field, name);
      this.setAgents(this.agents.map(a => Object.assign({}, a, { [field]: a[field].filter(n => n !== name) })));
    },

    // copyName returns an unused "X (copy)" / "X (copy) 2" name.
    copyName(name, taken) {
      const base = name + ' ' + this.i18n.agentStudioCopySuffix;
      let candidate = base;
      let n = 1;
      while (taken.includes(candidate)) {
        n++;
        candidate = base + ' ' + n;
      }
      return candidate;
    },
    nameTaken(name, existing) {
      return existing.some(n => n.toLowerCase() === String(name || '').trim().toLowerCase());
    },
    // A rename onto another row's name would overwrite it, so the server refuses it.
    renameCollides(draft, item, rows) {
      if (draft.name === item.name) return false;
      return this.nameTaken(draft.name, rows.filter(r => r.id !== item.id).map(r => r.name));
    },

    memoryPersonaDirty() {
      return ['memoryPersona', 'reconcilePersona']
        .some(key => (this.memoryOptions[key] || '') !== (this.savedMemoryOptions[key] || ''));
    },
    confirmDelete(kind, item, remove) {
      this.deleteTarget = { kind, item, remove };
      this.confirmDeleteDialog = true;
    },
    cancelDelete() {
      this.confirmDeleteDialog = false;
      this.deleteTarget = null;
    },
    async performDelete() {
      const target = this.deleteTarget;
      this.cancelDelete();
      if (target) await target.remove();
    },
    deleteTitle() {
      return ({
        agent: this.i18n.agentStudioDeleteAgentTitle,
        skill: this.i18n.agentStudioDeleteSkillTitle,
        automation: this.i18n.agentStudioDeleteAutomationTitle,
      })[this.deleteTarget.kind];
    },
    deleteConfirmText() {
      return ({
        agent: this.i18n.agentStudioDeleteAgentConfirm,
        skill: this.i18n.agentStudioDeleteSkillConfirm,
        automation: this.i18n.agentStudioDeleteAutomationConfirm,
      })[this.deleteTarget.kind];
    },
    onChangeUseMemoryScanner(newValue) {
      if (newValue) {
        this.scanHistoricalDialog = true;
      }
    },
    cancelScanHistorical() {
      this.scanHistoricalDialog = false;
      this.memoryOptions.useMemoryScanner = false;
    },
    saveScanHistorical(scanHistorical) {
      this.scanHistoricalDialog = false;
      if (scanHistorical) {
        this.memoryOptions.dontScanBefore = '';
      } else {
        this.memoryOptions.dontScanBefore = new Date().toISOString();
      }
    }
  }
}});
