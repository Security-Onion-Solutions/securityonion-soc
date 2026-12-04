// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

loadPageTemplate('page-agentmonitor', 'pages/agentmonitor.html');

const MONITOR_TICK_MS = 1000;

// Matches the backend's agentStreamFlushIntervalMs; refetching faster finds nothing new.
const MONITOR_TRANSCRIPT_REFRESH_MS = 1000;

const MONITOR_PHASE_WAITING_LLM = 'waiting_llm';
const MONITOR_PHASE_INVOKING_TOOL = 'invoking_tool:';
const MONITOR_DELEGATE_TOOL = 'delegate_to_';

const emptyPool = () => ({
  queued: 0, running: 0, maxConcurrent: 0, maxQueueDepth: 0,
  peakQueued: 0, peakRunning: 0, rejected: 0, deduped: 0, busy: 0, agents: [],
});

// Assistant methods that tool-use-card, delegation-child and session conversion rely on.
const monitorDelegationCtx = () => pickMethods(routes.find(r => r.name === 'assistant').component.methods, [
  'displayStatus', 'hasPendingDescendantApproval', 'getToolStatusIcon', 'getToolStatusColor', 'getToolStatusTitle',
  'sessionTools', 'getSessionToolMap',
  'pendingChildTools', 'delegateOwnCredits', 'delegateOwnOutputTokens', 'delegationHasCollapsedContent',
  'ensureChildSession',
  // Not formatMarkdown: the assistant's renders clickable choice buttons.
  'formatCount', 'formatTimestamp', 'dedupeToolUseBlocks', 'nbspRegexOp', 'calculateContextOfMessage',
  'convertBackendMessagesToFrontend', 'processToolResultMessage', 'processOldFormatToolResult',
  'extractMessageContent', 'processToolUseBlocks', 'collectResolvedToolUseIds', 'isPartialMessage', 'isActiveToolTurn', 'indexSubSessions',
  'reconstructDelegateChildSessions', 'reconstructChildSession', 'finalizeResolvedDelegations', 'updateContextLength', 'calculateContextFromUsage',
]);

function pickMethods(module, names) {
  const picked = {};
  for (const name of names) {
    if (module && module[name]) picked[name] = module[name];
  }
  return picked;
}

routes.push({ path: '/agentmonitor/:itemId?/:sessionId?', name: 'agentmonitor', component: {
  template: '#page-agentmonitor',
  provide() { return { delegationCtx: this, agentMonitorCtx: this }; },
  data() { return {
    i18n: this.$root.i18n,
    paramsLoaded: false,
    assistantEnabled: false,
    agentic: false,
    agentMapping: {},

    schedulerRunning: true,
    pool: emptyPool(),
    items: [],
    // The runs in flight, for the run strip.
    runs: [],
    automations: [],
    showStopDialog: false,
    // { automationId, runId, name, enabled }
    stopRunTarget: null,
    stopReturnFocus: null,
    // runId -> true while its Stop request is pending.
    stopPending: {},
    // runId -> automation name, once this page stopped it, so its close is announced.
    stopRequested: {},
    automationAnnouncement: '',

    historyRuns: [],
    historyTotal: 0,
    historyPage: 1,
    historyItemsPerPage: 10,
    historyAutomationId: '',
    historySearch: '',
    hideEmptyRuns: true,
    historyLoaded: false,
    historyLoading: false,
    historyNeedsCount: true,
    // The server pages at most 500.
    historyItemsPerPageOptions: [10, 50, 250],
    // Discards out-of-order responses.
    historyRequest: 0,
    expandedRuns: [],
    // From a ?run= link.
    linkedRunId: '',
    pendingRunId: '',
    // runId -> { items, loading }
    runItems: {},
    showOptionsDialog: false,

    sessionStarts: {},
    // sessionId -> outcome, for Run History's attempt rows.
    sessionOutcomes: {},
    missingSessions: [],
    inFlightRunIds: [],
    // sessionId -> { agent, messages, subSessionIds }
    transcripts: {},
    transcriptLoading: false,
    transcriptRefreshTimer: null,
    activityLoading: false,
    // generatedAt of the activity shown, in ms; anything older is dropped.
    activityGeneratedAt: 0,

    // Written by the reused assistant conversion.
    sessionToolState: new Map(),
    delegationChildren: new Map(),
    contextLength: 0,
    contextStartMessageIndex: -1,
    currentChatId: '',

    selectedItemId: '',
    selectedSessionId: '',
    expandedItems: [],
    expandedHistoryItems: [],
    itemTabs: {},

    collapsedSections: [],

    canChat: false,
    showModelThinking: true,
    paused: false,

    tickTimer: null,
    now: Date.now(),

    itemHeaders: [
      { title: '', value: 'expand', sortable: false, width: '48px' },
      { title: this.$root.i18n.agentMonitorAutomation, value: 'automationName' },
      { title: this.$root.i18n.agentMonitorGroup, value: 'groupKey', sortable: false },
      { title: this.$root.i18n.status, value: 'status', width: '120px' },
      { title: this.$root.i18n.agentMonitorDoing, value: 'activity', sortable: false },
      { title: this.$root.i18n.agentMonitorAgent, value: 'agentChain', sortable: false },
      { title: this.$root.i18n.attempt, value: 'attempts', width: '100px' },
      { title: this.$root.i18n.agentMonitorInState, value: 'updateTime', width: '110px' },
      { title: this.$root.i18n.agentMonitorElapsed, value: 'createTime', width: '110px' },
      { title: this.$root.i18n.actions, value: 'actions', sortable: false, width: '90px' },
    ],
    attemptHeaders: [
      { title: this.$root.i18n.attempt, value: 'attempt', sortable: false, width: '100px' },
      { title: this.$root.i18n.agentMonitorSession, value: 'sessionId', sortable: false },
      { title: this.$root.i18n.status, value: 'state', sortable: false, width: '120px' },
      { title: this.$root.i18n.agentMonitorStarted, value: 'startTime', sortable: false, width: '200px' },
      { title: this.$root.i18n.actions, value: 'actions', sortable: false, width: '90px' },
    ],
    expandedHeaders: [
      { title: 'key', value: 'key' },
      { title: 'value', value: 'value' },
    ],
    rightShiftedHeaders: ['attempts', 'createTime', 'updateTime', 'attempt', 'duration', 'startTime', 'done', 'failed'],
    historyHeaders: [
      { title: '', value: 'expand', sortable: false, width: '48px' },
      { title: this.$root.i18n.agentMonitorAutomation, value: 'automationName', sortable: false },
      { title: this.$root.i18n.automationStartedBy, value: 'startedByName', sortable: false },
      { title: this.$root.i18n.agentMonitorStarted, value: 'startTime', sortable: false, width: '200px' },
      { title: this.$root.i18n.duration, value: 'duration', sortable: false, width: '110px' },
      { title: this.$root.i18n.stateDone, value: 'done', sortable: false, width: '90px' },
      { title: this.$root.i18n.stateFailed, value: 'failed', sortable: false, width: '90px' },
      { title: this.$root.i18n.agentStudioAutomationOutcome, value: 'state', sortable: false, width: '120px' },
    ],
    runItemHeaders: [
      { title: '', value: 'expand', sortable: false, width: '48px' },
      { title: this.$root.i18n.agentMonitorGroup, value: 'groupKey', sortable: false },
      { title: this.$root.i18n.agentStudioAutomationOutcome, value: 'state', width: '120px' },
      { title: this.$root.i18n.error, value: 'error', sortable: false },
      { title: this.$root.i18n.attempt, value: 'attempts', width: '100px' },
      { title: this.$root.i18n.agentMonitorFinished, value: 'updateTime', width: '200px' },
      { title: this.$root.i18n.duration, value: 'duration', sortable: false, width: '110px' },
      { title: this.$root.i18n.actions, value: 'actions', sortable: false, width: '90px' },
    ],
    sortBy: [{ key: 'createTime', order: 'asc' }],
    itemsPerPage: 10,
    itemsPerPageOptions: [10, 50, 250, 1000],
  }},
  watch: {
    '$route': 'applyRoute',
    'sortBy': 'saveLocalSettings',
    'itemsPerPage': 'saveLocalSettings',
    'historyItemsPerPage': 'saveLocalSettings',
    'hideEmptyRuns': 'saveLocalSettings',
    // Changes pushed while disconnected were missed.
    '$root.connected'(connected) {
      if (connected && this.agentic && !this.paused) this.loadActivity(true);
    },
    // A card is removed when its run closes, taking its button with it.
    showStopDialog(open) {
      if (open) return;
      const button = this.stopReturnFocus;
      this.stopReturnFocus = null;
      this.$nextTick(() => {
        const target = button && button.isConnected ? button : document.getElementById('agentmonitor-inflight-heading');
        if (target) target.focus();
      });
    },
  },
  mounted() {
    this.reload();
    this.$root.subscribe('assistant:stream', this.onAgentStream);
    this.$root.subscribe('assistant:automation', this.onAutomationActivity);
  },
  beforeUnmount() {
    this.stopTick();
    this.$root.unsubscribe('assistant:stream', this.onAgentStream);
    this.$root.unsubscribe('assistant:automation', this.onAutomationActivity);
    clearTimeout(this.transcriptRefreshTimer);
  },
  methods: Object.assign({
    // Unreachable for a spectator, but the shared components reference them.
    approveTool() {},
    rejectTool() {},

    formatMarkdown(text) {
      return this.$root.formatMarkdownMermaid(this.$root.stripChoiceMarkers(text), !this.transcriptStreaming());
    },

    reload() {
      this.$root.startLoading();
      this.$root.loadParameters('assistant', this.initAssistant);
    },
    initAssistant(params) {
      params = params || {};
      this.assistantEnabled = params.enabled && this.$root.isLicensed('oai');
      this.agentic = params.agentic || false;
      this.agentMapping = params.agentMapping || {};
      this.paramsLoaded = true;
      if (this.assistantEnabled && this.agentic && this.$root.userHasPerm('automations/read')) {
        this.loadLocalSettings();
        this.applyRoute();
        this.loadData();
        this.startTick();
      }
      this.$root.stopLoading();
      this.$root.showAssistantFault();
    },
    applyRoute() {
      const route = this.$route || {};
      const params = route.params || {};
      this.selectedItemId = params.itemId || '';
      this.selectedSessionId = params.sessionId || '';
      if (this.selectedItemId && !this.selectedSessionId && !this.expandedItems.includes(this.selectedItemId)) {
        this.expandedItems = [this.selectedItemId];
      }
      if (this.selectedSessionId) this.loadTranscript(this.selectedSessionId);
      this.applyRunLink((route.query || {}).run);
    },
    // Agent Studio's Activity tab links runs here.
    applyRunLink(runId) {
      if (!runId || runId === this.linkedRunId) return;
      this.linkedRunId = runId;
      this.pendingRunId = runId;
      this.historySearch = runId;
      const collapsed = this.collapsedSections.indexOf('agentmonitor-history');
      if (collapsed !== -1) {
        this.collapsedSections.splice(collapsed, 1);
        this.saveLocalSettings();
      }
      // Otherwise the table's first options event loads it.
      if (this.historyLoaded) this.onHistoryFilterChanged();
    },
    openPendingRun() {
      if (!this.pendingRunId) return;
      const run = this.historyRuns.find(r => r.id === this.pendingRunId);
      this.pendingRunId = '';
      if (!run || !this.$root.userHasPerm('events/read')) return;
      if (!this.expandedRuns.includes(run.id)) this.expandedRuns.push(run.id);
      this.loadRunItems(run);
    },
    saveLocalSettings() {
      localStorage['settings.agentmonitor.sortBy'] = this.sortBy[0].key;
      localStorage['settings.agentmonitor.sortDesc'] = this.sortBy[0].order;
      localStorage['settings.agentmonitor.itemsPerPage'] = this.itemsPerPage;
      localStorage['settings.agentmonitor.historyItemsPerPage'] = this.historyItemsPerPage;
      localStorage['settings.agentmonitor.hideEmptyRuns'] = this.hideEmptyRuns;
      localStorage['settings.agentmonitor.collapsedSections'] = JSON.stringify(this.collapsedSections);
    },
    loadLocalSettings() {
      if (localStorage['settings.agentmonitor.sortBy']) this.sortBy[0].key = localStorage['settings.agentmonitor.sortBy'];
      if (localStorage['settings.agentmonitor.sortDesc']) this.sortBy[0].order = localStorage['settings.agentmonitor.sortDesc'];
      if (localStorage['settings.agentmonitor.itemsPerPage']) this.itemsPerPage = parseInt(localStorage['settings.agentmonitor.itemsPerPage']);
      if (localStorage['settings.agentmonitor.historyItemsPerPage']) this.historyItemsPerPage = parseInt(localStorage['settings.agentmonitor.historyItemsPerPage']);
      if (localStorage['settings.agentmonitor.hideEmptyRuns']) this.hideEmptyRuns = localStorage['settings.agentmonitor.hideEmptyRuns'] === 'true';
      if (localStorage['settings.agentmonitor.collapsedSections']) this.collapsedSections = JSON.parse(localStorage['settings.agentmonitor.collapsedSections']);
    },
    toggleShowSection(item) {
      if (this.isExpandedSection(item)) {
        this.collapsedSections.push(item);
      } else {
        this.collapsedSections.splice(this.collapsedSections.indexOf(item), 1);
      }
      this.saveLocalSettings();
    },
    isExpandedSection(item) {
      return this.collapsedSections.indexOf(item) == -1;
    },

    // Background refreshes only log, so a transient failure doesn't pop an error.
    reportLoadError(error, background) {
      if (background) console.error('Failed to refresh Agent Monitor:', error);
      else this.$root.showError(error);
    },
    async loadData(background = false) {
      this.now = Date.now();
      const loads = [this.loadActivity(background), this.loadAutomations(background)];
      // Until then, the table's first options event loads it.
      if (this.historyLoaded) {
        this.historyNeedsCount = true;
        loads.push(this.loadHistory(background));
      }
      if (this.selectedSessionId) loads.push(this.loadTranscript(this.selectedSessionId, background));
      await Promise.all(loads);
    },
    async loadAutomations(background = false) {
      try {
        this.automations = (await this.$root.papi.get('assistant/automations')).data || [];
      } catch (error) {
        this.reportLoadError(error, background);
      }
    },
    async loadActivity(background = false) {
      if (this.activityLoading) return;
      this.activityLoading = true;
      try {
        const response = await this.$root.papi.get('assistant/automations/activity');
        this.applyActivity(response.data || {});
      } catch (error) {
        this.reportLoadError(error, background);
      } finally {
        this.activityLoading = false;
      }
    },
    onAutomationActivity(activity) {
      if (activity && !this.paused) this.applyActivity(activity);
    },
    applyActivity(activity) {
      // A slow fetch can land after a newer push.
      const generatedAt = Date.parse(activity.generatedAt) || 0;
      if (generatedAt && generatedAt < this.activityGeneratedAt) return;
      if (generatedAt) this.activityGeneratedAt = generatedAt;

      this.schedulerRunning = activity.schedulerRunning !== false;
      this.pool = Object.assign(emptyPool(), activity.pool || {});

      // Open items are listed per automation, so two runs of one repeat them.
      const items = [];
      const seen = new Set();
      for (const run of activity.runs || []) {
        for (const item of run.items || []) {
          if (seen.has(item.id)) continue;
          seen.add(item.id);
          const row = Object.assign({}, item, {
            automationName: run.displayName || item.automationId,
            phases: item.phases || [],
            queued: !!item.queued,
          });
          row.status = this.displayState(row);
          items.push(row);
        }
      }
      this.items = items;
      this.initItemTabs(items);

      this.runs = (activity.runs || []).map(run => Object.assign({}, run, {
        automationName: run.displayName || run.automationId,
        items: run.items || [],
        startedByName: run.startedBy || '',
        stoppedByName: run.stoppedBy || '',
      }));
      this.runs.forEach(run => this.populateRunUsers(run));

      const runIds = (activity.runs || []).map(run => run.id);
      this.$root.takeClosedStopRequests(this.stopRequested, runIds).forEach(name => this.announce('ariaAutomationStopped', name));
      const finished = this.inFlightRunIds.some(id => !runIds.includes(id));
      this.inFlightRunIds = runIds;
      // A search holds still. No recount: that walks the whole history, per open tab, whenever a run ends.
      if (finished && this.historyLoaded && !(this.historySearch || '').trim()) this.loadHistory(true);
    },
    onHistoryOptions(options) {
      this.historyPage = options.page;
      this.historyItemsPerPage = options.itemsPerPage;
      this.loadHistory();
    },
    // Off page one, the resulting page change reloads.
    onHistoryFilterChanged() {
      this.historyNeedsCount = true;
      if (this.historyPage === 1) this.loadHistory();
      else this.historyPage = 1;
    },
    async loadHistory(background = false) {
      const request = ++this.historyRequest;
      const count = this.historyNeedsCount;
      const offset = (this.historyPage - 1) * this.historyItemsPerPage;
      if (!background) this.historyLoading = true;
      try {
        const response = await this.$root.papi.get('assistant/automations/runs', {
          params: {
            limit: this.historyItemsPerPage,
            offset,
            automationId: this.historyAutomationId || '',
            hideEmpty: this.hideEmptyRuns,
            q: (this.historySearch || '').trim(),
            count,
          },
        });
        if (request !== this.historyRequest) return;
        const page = response.data || {};
        this.historyRuns = (page.runs || []).map(run => Object.assign({}, run, {
          automationName: run.displayName || run.automationId,
          startedByName: run.startedBy || '',
          stoppedByName: run.stoppedBy || '',
        }));
        this.historyRuns.forEach(run => this.populateRunUsers(run));
        const listed = offset + this.historyRuns.length;
        if (count && typeof page.total === 'number') {
          this.historyTotal = page.total;
          this.historyNeedsCount = false;
        } else if (!page.hasMore) {
          this.historyTotal = listed;
        } else {
          // Runs finished since the last count shift rows past it.
          this.historyTotal = Math.max(this.historyTotal, listed + 1);
        }
        this.historyLoaded = true;
        this.openPendingRun();
      } catch (error) {
        this.reportLoadError(error, background);
      } finally {
        if (request === this.historyRequest) this.historyLoading = false;
      }
    },
    historyAutomationItems() {
      return [{ title: this.i18n.all, value: '' }].concat(this.automations.map(a => ({ title: a.displayName, value: a.id })));
    },
    async onToggleRun(run, isExpanded, toggleExpand, internalItem) {
      toggleExpand(internalItem);
      if (!isExpanded && !(await this.loadRunItems(run))) toggleExpand(internalItem);
    },
    // A finished run's items never change.
    async loadRunItems(run) {
      if (this.runItems[run.id]) return true;
      this.runItems[run.id] = { items: [], loading: true };
      try {
        // Alerts aren't shown; 0 would fetch the server default of 500.
        const response = await this.$root.papi.get(
          'assistant/automations/' + encodeURIComponent(run.automationId) + '/runs/' + encodeURIComponent(run.id),
          { params: { alertLimit: 1 } });
        const details = response.data || {};
        for (const session of details.sessions || []) {
          if (session.createTime) this.sessionStarts[session.sessionId] = session.createTime;
          if (session.outcome) this.sessionOutcomes[session.sessionId] = session.outcome;
          if (session.missing && !this.missingSessions.includes(session.sessionId)) this.missingSessions.push(session.sessionId);
        }
        const items = (details.items || [])
          .map(item => Object.assign({}, item, { automationName: run.automationName }))
          .sort((a, b) => new Date(b.updateTime) - new Date(a.updateTime));
        this.runItems[run.id] = { items, loading: false };
        this.initItemTabs(items);
        return true;
      } catch (error) {
        delete this.runItems[run.id];
        this.$root.showError(error);
        return false;
      }
    },
    runItemsOf(run) {
      return (this.runItems[run.id] || {}).items || [];
    },
    runItemsLoading(run) {
      return !!(this.runItems[run.id] || {}).loading;
    },
    historyItems() {
      return Object.values(this.runItems).flatMap(entry => entry.items);
    },
    runItemCount(run, state) {
      return (run.itemCounts || {})[state] || 0;
    },
    runDurationMs(run) {
      if (!run.startTime || !run.endTime) return 0;
      return Math.max(0, new Date(run.endTime).getTime() - new Date(run.startTime).getTime());
    },
    initItemTabs(rows) {
      rows.forEach(i => { if (!this.itemTabs[i.id]) this.itemTabs[i.id] = 'details'; });
    },

    async loadTranscript(sessionId, background = false) {
      if (!sessionId || !this.$root.userHasPerm('assistant/read_authored')) return;
      if (!background) this.transcriptLoading = true;
      try {
        const response = await this.$root.papi.get('assistant/sessions/' + encodeURIComponent(sessionId));
        this.transcripts[sessionId] = this.buildTranscript(response.data || {});
      } catch (error) {
        const status = error.response && error.response.status;
        if (status === 403 || status === 404) delete this.transcripts[sessionId];
        else this.reportLoadError(error, background);
      } finally {
        this.transcriptLoading = false;
      }
    },
    buildTranscript(data) {
      const session = data.session || {};
      this.sessionToolState = new Map();
      this.delegationChildren = new Map();
      this.currentChatId = session.sessionId || '';
      this._loadSubSessions = this.indexSubSessions(data.subSessions);
      let messages;
      try {
        messages = this.convertBackendMessagesToFrontend(data.history || []);
      } finally {
        this._loadSubSessions = null;
      }
      // Drop the objective, which is stored as a user turn.
      messages = messages.filter(m => m.role === 'assistant');
      this.settleSpectatorTools(messages);
      return {
        agent: session.model || '',
        messages: messages,
        subSessionIds: (data.subSessions || []).map(s => (s.session || {}).sessionId).filter(Boolean),
        streaming: this.messagesStreaming(messages),
      };
    },
    // Automated sessions have no approver; a tool without a result is still running.
    settleSpectatorTools(messages) {
      for (const message of messages || []) {
        for (const toolUse of message.toolUses || []) {
          if (toolUse.status === 'pending_approval') {
            toolUse.status = 'executing';
            toolUse.approved = true;
          }
          if (toolUse.childSession) this.settleSpectatorTools(toolUse.childSession.messages);
        }
      }
    },
    // Includes children from activity: a new delegation streams before it is stored.
    watchedSessionIds() {
      const root = this.selectedSessionId;
      if (!root) return [];
      const ids = [root].concat((this.transcripts[root] || {}).subSessionIds || []);
      for (const item of this.items) {
        for (const phase of item.phases || []) {
          if (phase.rootSessionId === root) ids.push(phase.sessionId);
        }
      }
      return ids;
    },
    // Refetch rather than merge, so live and stored transcripts are built the same way.
    onAgentStream(event) {
      if (this.paused || !event || !this.watchedSessionIds().includes(event.sessionId)) return;
      this.scheduleTranscriptRefresh();
    },
    scheduleTranscriptRefresh() {
      if (this.transcriptRefreshTimer) return;
      this.transcriptRefreshTimer = setTimeout(() => {
        this.transcriptRefreshTimer = null;
        this.loadTranscript(this.selectedSessionId, true);
      }, MONITOR_TRANSCRIPT_REFRESH_MS);
    },
    modelFor(agent) {
      return this.agentMapping[agent] || '';
    },

    // Keyed on the route, not a resolved row, so a stale link reaches the not-found view.
    level() {
      return this.selectedSessionId ? 2 : 1;
    },
    selectedItem() {
      if (!this.selectedItemId) return null;
      return this.items.concat(this.historyItems()).find(i => i.id === this.selectedItemId) || null;
    },
    watchedSessionId() {
      return this.selectedSessionId;
    },
    watchedTranscript() {
      return this.transcripts[this.selectedSessionId] || null;
    },
    // A cut-off turn keeps its partial tag after the item ends, so only a live item counts.
    transcriptStreaming() {
      const transcript = this.watchedTranscript();
      return !!transcript && !!transcript.streaming && this.watchedIsLive();
    },
    messagesStreaming(messages) {
      return (messages || []).some(message => this.isPartialMessage(message) ||
        (message.toolUses || []).some(toolUse => toolUse.childSession && this.messagesStreaming(toolUse.childSession.messages)));
    },
    watchedIsLive() {
      const item = this.selectedItem();
      if (!item || this.isTerminal(item.state)) return false;
      const sessionIds = item.sessionIds || [];
      return sessionIds[sessionIds.length - 1] === this.selectedSessionId;
    },
    liveSessionOf(item) {
      const sessionIds = item.sessionIds || [];
      return sessionIds[sessionIds.length - 1] || '';
    },
    breadcrumbs() {
      // A disabled crumb with a `to` still renders as a clickable-looking anchor.
      const atRoot = this.level() === 1;
      const crumbs = [{ title: this.i18n.agentMonitor, to: atRoot ? null : { name: 'agentmonitor' }, disabled: atRoot }];
      if (this.level() === 2) {
        const item = this.selectedItem();
        const label = item
          ? item.automationName + (item.groupKey ? ' — ' + item.groupKey : '')
          : this.i18n.agentMonitorSession;
        crumbs.push({ title: label, to: null, disabled: true });
      }
      return crumbs;
    },

    buildSessionLink(itemId, sessionId) {
      return { name: 'agentmonitor', params: { itemId: itemId, sessionId: sessionId } };
    },
    // One row per recorded session, newest first. Not keyed to the attempts counter:
    // a claim that died before recording its session leaves no gap in session_ids. Each
    // session's outcome comes from the server, which knows which run made it.
    attemptsFor(item) {
      const sessionIds = item.sessionIds || [];
      const outcomes = item.sessionOutcomes || this.sessionOutcomes;
      return sessionIds.map((sessionId, index) => {
        const last = index === sessionIds.length - 1;
        const outcome = outcomes[sessionId];
        let state = last ? item.state : 'failed';
        if (outcome === 'failed' || outcome === 'stopped') state = outcome;
        return {
          attempt: index + 1,
          sessionId,
          live: outcome ? outcome === 'running' : last && !this.isTerminal(item.state),
          state,
          startTime: this.sessionStarts[sessionId] || '',
          watchable: !this.missingSessions.includes(sessionId),
        };
      }).reverse();
    },
    itemDetails(item) {
      const rows = [
        { key: this.i18n.agentMonitorItemId, value: item.id },
        { key: this.i18n.agentMonitorRunId, value: item.runId || '—', help: this.i18n.agentMonitorRunIdHelp },
        { key: this.i18n.agentMonitorAutomation, value: item.automationName, link: this.automationConfigLink(item) },
        { key: this.i18n.agentMonitorGroup, value: item.groupKey || '—' },
        { key: this.i18n.status, value: this.stateLabel(this.displayState(item)) },
        { key: this.i18n.attempt, value: item.attempts },
        { key: this.i18n.dateCreated, value: this.$root.formatDateTime(item.createTime) },
        { key: this.i18n.agentMonitorLastChanged, value: this.$root.formatDateTime(item.updateTime), help: this.i18n.agentMonitorInStateHelp },
      ];
      if (item.error) rows.push({ key: this.i18n.error, value: item.error });
      return rows;
    },
    // The Config page loads its settings with config/read.
    canOpenConfigEntry() {
      return this.$root.userHasPerm('config/read') && this.$root.userHasPerm('config/write');
    },
    automationConfigLink(item) {
      if (!item.automationId || !this.$root.userHasPerm('assistant/read')) return null;
      return { name: 'agentstudio', query: { tab: 'automations', automation: item.automationId } };
    },
    kvRows(obj) {
      return Object.entries(obj || {}).map(([key, value]) => ({
        key,
        value: value === null || value === undefined ? '—'
          : typeof value === 'object' ? JSON.stringify(value) : String(value),
      }));
    },
    kvTabs(item) {
      return item.result ? ['details', 'payload', 'result'] : ['details', 'payload'];
    },
    tabRows(item, tab) {
      if (tab === 'payload') return this.kvRows(item.payload);
      if (tab === 'result') return this.kvRows(item.result);
      return this.itemDetails(item);
    },
    // Claims that died before their session was recorded.
    attemptsWithoutSession(item) {
      return Math.max(0, (item.attempts || 0) - (item.sessionIds || []).length);
    },

    isTerminal(state) {
      return state === 'done' || state === 'failed';
    },
    // A claimed item waiting for a pool slot is stored as running.
    displayState(item) {
      return item.state === 'running' && item.queued ? 'queued' : item.state;
    },
    stateLabel(state) {
      return ({
        pending: this.i18n.statePending,
        queued: this.i18n.stateQueued,
        running: this.i18n.stateRunning,
        applying: this.i18n.stateApplying,
        done: this.i18n.stateDone,
        failed: this.i18n.stateFailed,
        succeeded: this.i18n.completed,
        stopping: this.i18n.stateStopping,
        stopped: this.i18n.stateStopped,
      })[state] || state;
    },
    stateColor(state) {
      return ({ running: 'primary', applying: 'info', pending: 'warning', queued: 'warning', failed: 'error', stopping: 'warning' })[state] || '';
    },

    populateRunUsers(run) {
      this.$root.populateUserDetails(run, 'startedBy', 'startedByName');
      this.$root.populateUserDetails(run, 'stoppedBy', 'stoppedByName');
    },
    runCardState(run) {
      return this.$root.automationRunStopping(run) ? 'stopping' : run.state;
    },
    runStartedByLabel(run) {
      return run.startedBy ? run.startedByName || run.startedBy : this.i18n.schedule;
    },
    runElapsedMs(run) {
      return run.startTime ? Math.max(0, this.now - new Date(run.startTime).getTime()) : 0;
    },
    runCardSubtitle(run) {
      if (this.$root.automationRunStopping(run)) {
        const ending = run.items.filter(item => item.state === 'running' && item.runId === run.id).length;
        if (!ending) return this.i18n.stateStopped;
        return this.$root.localizeMessage('agentMonitorRunStoppingWaiting', { count: ending });
      }
      const card = { startedBy: this.runStartedByLabel(run), elapsed: this.formatElapsed(this.runElapsedMs(run)) };
      if (!run.items.length) return this.$root.localizeMessage('agentMonitorRunCardScanning', card);
      return this.$root.localizeMessage('agentMonitorRunCard', Object.assign(card, { count: run.items.length }));
    },
    // Null once the automation is deleted, which leaves nothing to turn off.
    runAutomationEnabled(run) {
      const automation = this.automations.find(a => a.id === run.automationId);
      return automation ? !!automation.enabled : null;
    },
    runStopLabel(run) {
      let key = 'ariaAutomationStop';
      if (this.$root.automationRunStopping(run)) key = this.runAutomationEnabled(run) ? 'ariaAutomationStopAgain' : 'ariaAutomationStopAgainOff';
      return this.$root.replaceActionVar(this.i18n[key], 'name', run.automationName);
    },
    runStoppedNote(run) {
      const time = this.$root.formatDateTime(run.stopTime);
      if (!run.stoppedBy) return this.$root.localizeMessage('agentMonitorRunStoppedNoUser', { time });
      return this.$root.localizeMessage('agentMonitorRunStoppedBy', { user: run.stoppedByName || run.stoppedBy, time });
    },
    announce(key, name) {
      this.automationAnnouncement = this.$root.replaceActionVar(this.i18n[key], 'name', name);
    },
    // Reloads the automations first, so a change made in Agent Studio decides whether turning off is offered.
    async openStopRun(run, event) {
      if (this.stopPending[run.id]) return;
      this.stopReturnFocus = event && event.currentTarget ? event.currentTarget : null;
      this.$root.startLoading();
      try {
        await this.loadAutomations();
      } finally {
        this.$root.stopLoading();
      }
      this.stopRunTarget = { automationId: run.automationId, runId: run.id, name: run.automationName, enabled: this.runAutomationEnabled(run) };
      this.showStopDialog = true;
    },
    async stopRun(target, disable) {
      if (!target || this.stopPending[target.runId]) return;
      this.stopPending[target.runId] = true;
      this.$root.startLoading();
      try {
        await this.$root.stopAutomationRun(target.automationId, target.runId, disable);
        this.stopRequested[target.runId] = target.name;
        this.announce('ariaAutomationStopping', target.name);
      } catch (error) {
        this.$root.showError(error);
      } finally {
        // Also after an error: a Stop and turn off whose turn-off failed has still stopped the run.
        // Applies even while paused, so the card shows Stopping.
        await this.loadActivity(true);
        // The card's Stop label depends on whether the automation is still on.
        if (disable) await this.loadAutomations(true);
        delete this.stopPending[target.runId];
        this.$root.stopLoading();
      }
    },

    agentOf(item) {
      return (this.automations.find(a => a.id === item.automationId) || {}).agent || '';
    },
    // An agent at its own limit holds work back even when the pool has a free slot.
    blockedBy(item) {
      const agent = this.agentOf(item);
      const load = (this.pool.agents || []).find(a => a.name === agent);
      return load && load.maxConcurrentInstances && load.running >= load.maxConcurrentInstances ? agent : '';
    },
    agentChain(item) {
      const agents = [];
      for (const phase of item.phases || []) {
        if (phase.agent && !agents.includes(phase.agent)) agents.push(phase.agent);
      }
      if (!agents.length && this.agentOf(item)) agents.push(this.agentOf(item));
      return agents;
    },
    activityFor(item) {
      if (this.isTerminal(item.state)) return '';
      if (item.state === 'applying') return this.i18n.agentMonitorApplyingResults;
      // Dispatch skips jobs whose agent is at its limit, so there is no queue position.
      if (item.state === 'pending' || item.queued) {
        const blocked = this.blockedBy(item);
        return blocked ? this.i18n.agentMonitorWaitingOnAgent + ' ' + blocked : '';
      }
      // A delegating session just waits on its child; report the one doing the work.
      const phases = item.phases || [];
      const working = phases.filter(p => !this.isDelegating(p.phase));
      const phase = working[working.length - 1] || phases[phases.length - 1];
      return phase ? this.describePhase(phase.phase) : this.i18n.agentMonitorPreparing;
    },
    isDelegating(phase) {
      return !!phase && phase.startsWith(MONITOR_PHASE_INVOKING_TOOL + MONITOR_DELEGATE_TOOL);
    },
    describePhase(phase) {
      if (phase === MONITOR_PHASE_WAITING_LLM) return this.i18n.agentMonitorWaitingOnModel;
      if (phase && phase.startsWith(MONITOR_PHASE_INVOKING_TOOL)) {
        const tool = phase.slice(MONITOR_PHASE_INVOKING_TOOL.length);
        if (tool.startsWith(MONITOR_DELEGATE_TOOL)) return this.i18n.agentMonitorDelegatingTo + ' ' + tool.slice(MONITOR_DELEGATE_TOOL.length);
        return this.i18n.agentMonitorInvoking + ' ' + tool;
      }
      return phase || '';
    },

    elapsedMs(item) {
      const start = new Date(item.createTime).getTime();
      const end = this.isTerminal(item.state) ? new Date(item.updateTime).getTime() : this.now;
      return Math.max(0, end - start);
    },
    inStateMs(item) {
      if (this.isTerminal(item.state)) return 0;
      return Math.max(0, this.now - new Date(item.updateTime).getTime());
    },
    formatElapsed(ms) {
      const total = Math.floor(ms / 1000);
      const mins = Math.floor(total / 60);
      const secs = total % 60;
      return mins + ':' + String(secs).padStart(2, '0');
    },
    withLimit(count, limit) {
      return count + ' / ' + (limit ? limit : this.i18n.agentMonitorNoLimit);
    },
    // Whole pool, chats included: they share the slots automations wait for.
    poolLabel() {
      return this.withLimit(this.pool.running, this.pool.maxConcurrent);
    },
    queuedLabel() {
      return this.withLimit(this.pool.queued, this.pool.maxQueueDepth);
    },
    poolSaturated() {
      return !!this.pool.maxConcurrent && this.pool.running >= this.pool.maxConcurrent && this.pool.queued > 0;
    },

    startTick() {
      this.stopTick();
      this.tickTimer = setInterval(this.tick, MONITOR_TICK_MS);
    },
    stopTick() {
      if (this.tickTimer) clearInterval(this.tickTimer);
      this.tickTimer = null;
    },
    // Resuming catches up on what was ignored while paused.
    togglePaused() {
      this.paused = !this.paused;
      if (!this.paused) this.loadActivity(true);
    },
    tick() {
      if (!this.paused) this.now = Date.now();
    },
  }, monitorDelegationCtx())
}});
