// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

loadPageTemplate('component-agentstudio-automations', 'pages/agentstudio-automations.html');

// Matches the server's limit.
const AUTOMATION_NAME_MAX_LENGTH = 100;

const AUTOMATION_RUNS_PAGE = 20;

// The Agent Studio's Automations tab; `ctx` is the Agent Studio page.
components.push({
  name: 'agentstudio-automations',
  component: {
    template: '#component-agentstudio-automations',
    inject: { ctx: { from: 'agentStudioCtx' } },
    data() { return {
      i18n: this.$root.i18n,
      createAutomationDialog: false,
      newAutomation: {},
      automations: [],
      expandedAutomations: [],
      creatorNames: {},
      // id -> { runs, backlog, hasMore, loading }
      automationRuns: {},
      // automationId -> request counter, so an older history response can't overwrite a newer one.
      automationRunRequests: {},
      // automationId -> the run in flight, from the activity snapshot or a Run now response.
      activeRuns: {},
      // generatedAt of the activity applied, in ms; anything older is dropped.
      automationActivityGeneratedAt: 0,
      automationLive: false,
      // automationId -> true while its Run now or Stop request is pending.
      actionPending: {},
      // runId -> automation name once this page stopped that run, so its close is announced.
      stopRequested: {},
      showStopDialog: false,
      // { id, name, enabled, runId }
      stopAutomationTarget: null,
      stopReturnFocus: null,
      automationAnnouncement: '',
      automationTabs: {},
      automationDrafts: {},
      sortByAutomations: [{ key: 'displayName', order: 'asc' }],
      runItemsPerPage: 10,
      runHeaders: [
        // Lowercase key: the browser lowercases the template's #item.<key> slot name.
        { title: this.$root.i18n.startTime, value: 'startTime', key: 'starttime', sortable: false },
        { title: this.$root.i18n.automationStartedBy, value: 'startedBy', key: 'startedby', sortable: false },
        { title: this.$root.i18n.stateDone, value: 'done', key: 'done', sortable: false },
        { title: this.$root.i18n.stateFailed, value: 'failed', key: 'failed', sortable: false },
        { title: this.$root.i18n.agentStudioAutomationOutcome, value: 'state', key: 'state', sortable: false },
        { title: this.$root.i18n.actions, value: 'actions', key: 'actions', sortable: false, width: '90px' },
      ],
    }},
    computed: {
      // Computed: the permission list can change on the background info refresh, and the row's
      // Manual Control cell would appear without its header.
      automationHeaders() {
        const headers = [
          { title: '', value: 'expand', sortable: false, width: '48px' },
          { title: this.i18n.agentStudioName, value: 'displayName' },
          { title: this.i18n.kind, value: 'automationKind', width: '160px' },
          { title: this.i18n.agentStudioAutomationInterval, value: 'intervalSeconds', width: '130px' },
          { title: this.i18n.agentStudioAutomationAgent, value: 'agent' },
          { title: this.i18n.status, value: 'status', sortable: false, width: '200px' },
          { title: this.i18n.agentStudioAutomationAutoStart, value: 'enabled', sortable: false, width: '110px' },
        ];
        if (this.ctx.canEditConfig()) headers.push({ title: this.i18n.agentStudioAutomationManualControl, value: 'actions', sortable: false, width: '150px' });
        return headers;
      },
    },
    watch: {
      // The tab mounts on first view and stays mounted, so live updates follow the selected tab.
      'ctx.tab': {
        immediate: true,
        handler(value) {
          if (value === 'automations') this.loadAutomations();
          else this.stopAutomationLive();
        },
      },
      // Changes pushed while disconnected were missed.
      '$root.connected'(connected) {
        if (connected && this.automationLive) this.loadAutomationActivity();
      },
      showStopDialog(open) {
        if (open || !this.stopReturnFocus) return;
        const button = this.stopReturnFocus;
        this.stopReturnFocus = null;
        this.$nextTick(() => button.focus());
      },
      'sortByAutomations': 'saveLocalSettings',
      'runItemsPerPage': 'saveLocalSettings',
    },
    created() {
      this.loadLocalSettings();
    },
    beforeUnmount() {
      this.stopAutomationLive();
    },
    methods: {
      saveLocalSettings() {
        this.ctx.saveSetting('sortByAutomations', this.sortByAutomations[0].key, 'displayName');
        this.ctx.saveSetting('sortDescAutomations', this.sortByAutomations[0].order, 'asc');
        this.ctx.saveSetting('runItemsPerPage', this.runItemsPerPage, 10);
      },
      loadLocalSettings() {
        if (localStorage['settings.agentstudio.sortByAutomations']) this.sortByAutomations[0].key = localStorage['settings.agentstudio.sortByAutomations'];
        if (localStorage['settings.agentstudio.sortDescAutomations']) this.sortByAutomations[0].order = localStorage['settings.agentstudio.sortDescAutomations'];
        if (localStorage['settings.agentstudio.runItemsPerPage']) this.runItemsPerPage = parseInt(localStorage['settings.agentstudio.runItemsPerPage']);
      },
      openRouteAutomation() {
        const query = (this.$route || {}).query || {};
        if (!query.automation) return;
        const row = this.automations.find(a => a.id === query.automation);
        if (!row) return;
        this.ctx.tab = 'automations';
        if (!this.expandedAutomations.includes(row.id)) {
          // Same draft snapshot as the chevron, so edits don't touch the committed row.
          this.automationDrafts[row.id] = JSON.parse(JSON.stringify(row));
          this.expandedAutomations = this.expandedAutomations.concat([row.id]);
        }
      },
      automationIntervalHelp() {
        return this.i18n.agentStudioAutomationIntervalHelp.replace('{seconds}', this.ctx.savedAutomationTickSeconds);
      },
      setAutomations(automations) {
        this.automations = automations.slice();
        this.automations.forEach(a => {
          if (!this.automationTabs[a.id]) this.automationTabs[a.id] = 'general';
          // The editor never changes enabled, so a stale draft copy must not undo a turn-off on save.
          const draft = this.automationDrafts[a.id];
          if (draft) draft.enabled = a.enabled;
        });
      },
      async loadAutomations() {
        if (!this.ctx.agentic) return;
        this.$root.startLoading();
        try {
          const response = await this.$root.papi.get('assistant/automations');
          this.setAutomations(response.data || []);
          this.openRouteAutomation();
        } catch (error) {
          this.$root.showError(error);
        } finally {
          this.$root.stopLoading();
        }
        this.automations.forEach(a => this.loadAutomationRuns(a));
        // The user may have left the tab while the list loaded.
        if (this.ctx.tab === 'automations') this.startAutomationLive();
      },
      // force reloads even while a load is in flight; the older response is then dropped.
      async loadAutomationRuns(automation, more = false, force = false) {
        const current = this.automationRuns[automation.id];
        if (current && current.loading && !force) return;
        const request = (this.automationRunRequests[automation.id] || 0) + 1;
        this.automationRunRequests[automation.id] = request;
        const loaded = current ? current.runs : [];
        this.automationRuns[automation.id] = Object.assign({ runs: [] }, current, { loading: true });
        // A reload asks for as many as are loaded, so the older pages the user opened stay open.
        const limit = more ? AUTOMATION_RUNS_PAGE : Math.max(loaded.length, AUTOMATION_RUNS_PAGE);
        try {
          const response = await this.$root.papi.get('assistant/automations/' + encodeURIComponent(automation.id) + '/runs', {
            params: { limit, offset: more ? loaded.length : 0 },
          });
          if (request !== this.automationRunRequests[automation.id]) return;
          const history = response.data || {};
          this.automationRuns[automation.id] = {
            runs: (more ? loaded : []).concat(history.runs || []),
            backlog: history.backlog || {},
            hasMore: !!history.hasMore,
          };
        } catch (error) {
          if (request !== this.automationRunRequests[automation.id]) return;
          if (current) this.automationRuns[automation.id] = Object.assign({}, current, { loading: false });
          else delete this.automationRuns[automation.id];
          this.$root.showError(error);
        }
      },
      startAutomationLive() {
        if (!this.automationLive) {
          this.$root.subscribe('assistant:automation', this.onAutomationActivity);
          this.automationLive = true;
        }
        this.loadAutomationActivity();
      },
      stopAutomationLive() {
        if (!this.automationLive) return;
        this.$root.unsubscribe('assistant:automation', this.onAutomationActivity);
        this.automationLive = false;
      },
      async loadAutomationActivity() {
        this.$root.startLoading();
        try {
          const response = await this.$root.papi.get('assistant/automations/activity');
          this.onAutomationActivity(response.data || {});
        } catch (error) {
          this.$root.showError(error);
        } finally {
          this.$root.stopLoading();
        }
      },
      // A run that leaves the snapshot has closed, so its row reloads its history. That includes a
      // run only the history knew of, such as one Run now opened between two pushes.
      onAutomationActivity(snapshot) {
        if (!snapshot) return;
        // A slow fetch can land after a newer push.
        const generatedAt = Date.parse(snapshot.generatedAt) || 0;
        if (generatedAt && generatedAt < this.automationActivityGeneratedAt) return;
        if (generatedAt) this.automationActivityGeneratedAt = generatedAt;

        const next = {};
        for (const run of snapshot.runs || []) next[run.automationId] = run;

        const runIds = (snapshot.runs || []).map(run => run.id);
        this.$root.takeClosedStopRequests(this.stopRequested, runIds).forEach(name => this.announce('ariaAutomationStopped', name));

        for (const automation of this.automations) {
          const was = this.inFlightAutomationRun(automation);
          if (!was || (next[automation.id] && next[automation.id].id === was.id)) continue;
          this.loadAutomationRuns(automation, false, true);
        }
        this.activeRuns = next;
      },
      // The run in flight, from activity first, else the history's latest run.
      inFlightAutomationRun(automation) {
        if (this.activeRuns[automation.id]) return this.activeRuns[automation.id];
        const run = this.latestAutomationRun(automation);
        return this.$root.automationRunInFlight(run) ? run : null;
      },
      automationInFlight(automation) {
        return !!this.inFlightAutomationRun(automation);
      },
      automationStopping(automation) {
        return this.$root.automationRunStopping(this.inFlightAutomationRun(automation));
      },
      automationActionProps(automation) {
        const inFlight = this.automationInFlight(automation);
        const text = inFlight ? this.i18n.automationStop : this.i18n.automationStart;
        return {
          text,
          title: text,
          color: inFlight ? 'error' : 'primary',
          prependIcon: inFlight ? 'fa-stop' : 'fa-play',
          'data-aid': (inFlight ? 'agentstudio_automation_stop_' : 'agentstudio_automation_run_') + automation.id,
        };
      },
      automationActionLabel(automation) {
        let key = 'ariaAutomationStart';
        if (this.automationStopping(automation)) key = automation.enabled ? 'ariaAutomationStopAgain' : 'ariaAutomationStopAgainOff';
        else if (this.automationInFlight(automation)) key = 'ariaAutomationStop';
        return this.$root.replaceActionVar(this.i18n[key], 'name', automation.displayName);
      },
      announce(key, name) {
        this.automationAnnouncement = this.$root.replaceActionVar(this.i18n[key], 'name', name);
      },
      // One button for both, so focus stays on it when it changes. A pending request leaves it
      // aria-disabled rather than disabled, which would move focus off it.
      onAutomationAction(automation, event) {
        if (this.actionPending[automation.id]) return;
        if (this.automationInFlight(automation)) this.openStopAutomation(automation, event);
        else this.runAutomationNow(automation);
      },
      async runAutomationNow(automation) {
        if (this.actionPending[automation.id]) return;
        this.actionPending[automation.id] = true;
        this.$root.startLoading();
        try {
          const response = await this.$root.papi.post('assistant/automations/' + encodeURIComponent(automation.id) + '/runs');
          const run = response.data || {};
          this.activeRuns[automation.id] = run;
          this.announce('ariaAutomationRunStarted', automation.displayName);
          // Pushes are batched, so a run that opens and closes inside one window never shows up in one.
          await this.loadAutomationRuns(automation, false, true);
          const listed = this.automationHistory(automation).runs.find(r => r.id === run.id);
          const active = this.activeRuns[automation.id];
          if (listed && !['queued', 'running'].includes(listed.state) && active && active.id === run.id) {
            delete this.activeRuns[automation.id];
          }
        } catch (error) {
          this.$root.showError(error);
        } finally {
          delete this.actionPending[automation.id];
          this.$root.stopLoading();
        }
      },
      openStopAutomation(automation, event) {
        const run = this.inFlightAutomationRun(automation);
        if (!run) return;
        this.stopAutomationTarget = { id: automation.id, name: automation.displayName, enabled: !!automation.enabled, runId: run.id };
        this.stopReturnFocus = event && event.currentTarget ? event.currentTarget : null;
        this.showStopDialog = true;
      },
      // Posts the run the dialog opened for, so one that ended or was replaced meanwhile isn't stopped by mistake.
      async stopAutomation(disable) {
        const target = this.stopAutomationTarget;
        if (!target || this.actionPending[target.id]) return;
        this.actionPending[target.id] = true;
        this.$root.startLoading();
        try {
          await this.$root.stopAutomationRun(target.id, target.runId, disable);
          this.stopRequested[target.runId] = target.name;
          this.announce('ariaAutomationStopping', target.name);
        } catch (error) {
          this.$root.showError(error);
        } finally {
          // Also after an error: a refused Stop can mean the run already ended, and the row must stop offering Stop.
          // The push that closed the run can also land before the POST answers.
          await this.loadAutomationActivity();
          delete this.actionPending[target.id];
          this.$root.stopLoading();
        }
        if (disable) await this.loadAutomations();
      },
      automationHistory(automation) {
        return this.automationRuns[automation.id] || { runs: [] };
      },
      latestAutomationRun(automation) {
        return this.automationHistory(automation).runs[0] || null;
      },
      runItemCount(run, state) {
        return (run.itemCounts || {})[state] || 0;
      },
      // Run History only lists finished runs.
      runMonitorLink(run) {
        if (['succeeded', 'failed', 'stopped'].includes(run.state)) return { name: 'agentmonitor', query: { run: run.id } };
        return { name: 'agentmonitor' };
      },
      automationStatus(automation) {
        if (this.automationStopping(automation)) return 'stopping';
        const active = this.activeRuns[automation.id];
        if (active) return active.state;
        const history = this.automationRuns[automation.id];
        if (!history || (history.loading && !history.runs.length)) return '';
        const run = this.latestAutomationRun(automation);
        return run && ['queued', 'running', 'failed', 'stopped'].includes(run.state) ? run.state : 'idle';
      },
      runStartedByLabel(run) {
        return run.startedBy ? this.userLabel(run.startedBy) : this.i18n.schedule;
      },
      runOutcomeLabel(run) {
        if (run.state === 'stopped' && run.stoppedBy) {
          return this.$root.replaceActionVar(this.i18n.automationStoppedBy, 'user', this.userLabel(run.stoppedBy));
        }
        return this.automationStatusLabel(run.state);
      },
      automationBacklog(automation) {
        const backlog = this.automationHistory(automation).backlog || {};
        return ['pending', 'running', 'applying'].filter(state => backlog[state]).map(state => ({ state, count: backlog[state] }));
      },
      automationAgentItems() {
        return this.ctx.agents.filter(a => a.enabled).map(a => a.name);
      },
      // Keeps a stale agent listed so the field doesn't read blank.
      automationAgentChoices(automation) {
        const items = this.automationAgentItems();
        if (automation.agent && !items.includes(automation.agent)) items.push(automation.agent);
        return items;
      },
      // Falls back to the id: an API client, such as a Manager of Managers parent, isn't a user.
      userLabel(id) {
        if (!id) return '';
        if (this.creatorNames[id] === undefined) {
          this.creatorNames[id] = id;
          Promise.resolve(this.$root.getUserById(id))
            .then(user => { if (user) this.creatorNames[id] = this.$root.getUserDisplayName(user); })
            .catch(() => {});
        }
        return this.creatorNames[id];
      },
      automationKind(name) {
        return this.ctx.automationKinds.find(k => k.name === name) || null;
      },
      automationKindItems() {
        return this.ctx.automationKinds.map(k => ({ title: k.displayName, value: k.name }));
      },
      automationKindLabel(name) {
        const kind = this.automationKind(name);
        return kind ? kind.displayName : name;
      },
      automationKindFields(name) {
        const schema = ((this.automationKind(name) || {}).paramSchema || {}).json || {};
        const required = schema.required || [];
        const fields = Object.keys(schema.properties || {}).map(key => ({
          key: key,
          label: this.automationParamLabel(key),
          type: schema.properties[key].type,
          hint: schema.properties[key].description || '',
          default: schema.properties[key].default,
          required: required.includes(key),
        }));
        return fields.filter(f => f.required).concat(fields.filter(f => !f.required));
      },
      automationParamLabel(key) {
        const words = key.replace(/([a-z0-9])([A-Z])/g, '$1 $2');
        return words.charAt(0).toUpperCase() + words.slice(1);
      },
      automationParamDefaults(name) {
        const params = {};
        for (const field of this.automationKindFields(name)) {
          if (field.default !== undefined) params[field.key] = field.default;
          else params[field.key] = field.type === 'array' ? [] : '';
        }
        return params;
      },
      // Shaped for the server's strict decoder; blanks are dropped so the kind's defaults apply.
      automationParams(a) {
        const params = a.params || {};
        if (!this.automationKind(a.automationKind)) return Object.assign({}, params);
        const result = {};
        for (const field of this.automationKindFields(a.automationKind)) {
          let value = params[field.key];
          if (field.type === 'integer' || field.type === 'number') {
            if (value === '' || value === null || value === undefined) continue;
            value = Number(value);
          } else if (field.type === 'array') {
            value = (value || []).map(v => String(v).trim()).filter(v => v);
            if (!value.length) continue;
          } else if (typeof value === 'string') {
            value = value.trim();
            if (!value) continue;
          } else if (value === undefined) {
            continue;
          }
          result[field.key] = value;
        }
        return result;
      },
      // Mirrors the server's validation.
      automationValid(a) {
        const name = String(a.displayName || '').trim();
        if (!name || [...name].length > AUTOMATION_NAME_MAX_LENGTH) return false;
        if (!(Number(a.intervalSeconds) > 0) || !this.automationKind(a.automationKind)) return false;
        const agent = String(a.agent || '').trim();
        // A built-in's blank agent means its shipped one.
        if (!agent && !a.isSystem) return false;
        if (a.enabled && agent && !this.automationAgentItems().includes(agent)) return false;
        const params = this.automationParams(a);
        return this.automationKindFields(a.automationKind).every(f => !f.required || params[f.key] !== undefined);
      },
      formatInterval(seconds) {
        seconds = Number(seconds) || 0;
        if (seconds >= 3600 && seconds % 3600 === 0) return (seconds / 3600) + ' ' + this.i18n.hours;
        if (seconds >= 60 && seconds % 60 === 0) return (seconds / 60) + ' ' + this.i18n.minutes;
        return seconds + ' ' + this.i18n.seconds;
      },
      // Estimate only; the scheduler tick and in-progress runs shift it.
      automationNextRun(automation) {
        const run = this.latestAutomationRun(automation);
        if (!automation.enabled || !run || !run.startTime) return '';
        return this.$root.formatDateTime(new Date(new Date(run.startTime).getTime() + automation.intervalSeconds * 1000).toISOString());
      },
      automationLastRun(automation) {
        const run = this.latestAutomationRun(automation);
        return run && run.startTime ? this.$root.formatDateTime(run.startTime) : this.i18n.never;
      },
      automationStatusLabel(status) {
        return ({
          idle: this.i18n.stateIdle,
          pending: this.i18n.statePending,
          queued: this.i18n.stateQueued,
          running: this.i18n.stateRunning,
          applying: this.i18n.stateApplying,
          succeeded: this.i18n.completed,
          failed: this.i18n.stateFailed,
          stopping: this.i18n.stateStopping,
          stopped: this.i18n.stateStopped,
        })[status] || status;
      },
      automationStatusColor(status) {
        return ({ queued: 'warning', running: 'primary', failed: 'error', stopping: 'warning' })[status] || '';
      },
      // isSystem must match the stored automation or the server refuses the save.
      automationPayload(a) {
        return {
          displayName: String(a.displayName || '').trim(),
          automationKind: a.automationKind,
          agent: a.agent || '',
          enabled: !!a.enabled,
          intervalSeconds: Number(a.intervalSeconds) || 0,
          params: this.automationParams(a),
          isSystem: !!a.isSystem,
        };
      },
      // Reloads after writing: a params change cancels queued work, and edits aren't pushed.
      async updateAutomation(updated) {
        this.$root.startLoading();
        try {
          await this.$root.papi.put('assistant/automations/' + encodeURIComponent(updated.id), this.automationPayload(updated));
          await this.loadAutomations();
          return true;
        } catch (error) {
          this.$root.showError(error);
          return false;
        } finally {
          this.$root.stopLoading();
        }
      },
      async createAutomation(automation) {
        this.$root.startLoading();
        try {
          await this.$root.papi.post('assistant/automations', this.automationPayload(automation));
          await this.loadAutomations();
          return true;
        } catch (error) {
          this.$root.showError(error);
          return false;
        } finally {
          this.$root.stopLoading();
        }
      },
      draftForAutomation(automation) {
        return this.automationDrafts[automation.id] || automation;
      },
      onToggleAutomation(automation, toggleExpand, internalItem) {
        if (this.expandedAutomations.includes(automation.id)) {
          delete this.automationDrafts[automation.id];
        } else {
          this.automationDrafts[automation.id] = JSON.parse(JSON.stringify(automation));
          this.loadAutomationRuns(automation);
        }
        toggleExpand(internalItem);
      },
      automationDirty(item) {
        const draft = this.automationDrafts[item.id];
        if (!draft) return false;
        return JSON.stringify(this.automationPayload(draft)) !== JSON.stringify(this.automationPayload(item));
      },
      async saveAutomation(automation) {
        const draft = this.automationDrafts[automation.id];
        if (!draft || !this.automationValid(draft)) return;
        if (!(await this.updateAutomation(draft))) return;
        this.expandedAutomations = this.expandedAutomations.filter(id => id !== automation.id);
        delete this.automationDrafts[automation.id];
      },
      async toggleAutomationEnabled(automation) {
        // The server refuses saves for a kind it doesn't provide.
        if (!this.automationKind(automation.automationKind)) return;
        const updated = Object.assign({}, automation, { enabled: !automation.enabled });
        if (!this.automationValid(updated)) {
          this.$root.showError(this.i18n.agentStudioAutomationAgentUnavailable);
          return;
        }
        await this.updateAutomation(updated);
      },
      async removeAutomation(automation) {
        if (automation.isSystem) return;
        this.$root.startLoading();
        try {
          await this.$root.papi.delete('assistant/automations/' + encodeURIComponent(automation.id));
          this.expandedAutomations = this.expandedAutomations.filter(id => id !== automation.id);
          delete this.automationDrafts[automation.id];
          delete this.automationRuns[automation.id];
          await this.loadAutomations();
        } catch (error) {
          this.$root.showError(error);
        } finally {
          this.$root.stopLoading();
        }
      },
      async duplicateAutomation(automation) {
        await this.createAutomation({
          displayName: this.ctx.copyName(automation.displayName, this.automations.map(a => a.displayName)),
          automationKind: automation.automationKind, isSystem: false, enabled: false,
          agent: automation.agent || '', intervalSeconds: automation.intervalSeconds || 0,
          params: JSON.parse(JSON.stringify(automation.params || {})),
        });
      },
      showAddAutomation() {
        const kind = (this.ctx.automationKinds[0] || {}).name || '';
        this.newAutomation = {
          displayName: '',
          automationKind: kind,
          isSystem: false,
          enabled: false,
          agent: this.automationAgentItems()[0] || '',
          intervalSeconds: 300,
          params: this.automationParamDefaults(kind),
        };
        this.createAutomationDialog = true;
      },
      onNewAutomationKind(kind) {
        this.newAutomation.automationKind = kind;
        this.newAutomation.params = this.automationParamDefaults(kind);
      },
      async saveNewAutomation() {
        if (!this.automationValid(this.newAutomation)) return;
        if (!(await this.createAutomation(this.newAutomation))) return;
        this.createAutomationDialog = false;
        this.ctx.tab = 'automations';
      },
    },
  },
});
