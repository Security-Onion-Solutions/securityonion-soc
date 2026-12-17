// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

loadPageTemplate('component-agentstudio-agents', 'pages/agentstudio-agents.html');

// The Agent Studio's Agents tab; `ctx` is the Agent Studio page.
components.push({
  name: 'agentstudio-agents',
  component: {
    template: '#component-agentstudio-agents',
    inject: { ctx: { from: 'agentStudioCtx' } },
    data() { return {
      i18n: this.$root.i18n,
      createAgentDialog: false,
      newAgent: {},
      sortByAgents: [{ key: 'name', order: 'asc' }],
      expandedAgents: [],
      // Per-row active sub-tab, keyed by row id (mirrors the alerts page's activeTabs).
      agentTabs: {},
      // Working copies of expanded rows. The table shows committed values; edits go
      // to the draft and are applied only after a successful save.
      agentDrafts: {},
      agentHeaders: [
        { title: '', value: 'expand', sortable: false, width: '48px' },
        { title: this.$root.i18n.agentStudioName, value: 'name' },
        { title: this.$root.i18n.agentStudioRole, value: 'role' },
        { title: this.$root.i18n.agentStudioModel, value: 'model' },
        { title: this.$root.i18n.agentStudioSkills, value: 'skills', sortable: false },
        { title: this.$root.i18n.agentStudioDelegatesTo, value: 'canDelegateTo', sortable: false },
        { title: this.$root.i18n.agentStudioEnabled, value: 'enabled', sortable: false, width: '110px' },
      ],
      roleItems: [
        { title: this.$root.i18n.agentStudioOrchestrator, value: true },
        { title: this.$root.i18n.agentStudioSpecialist, value: false },
      ],
    }},
    computed: {
      agentNames() {
        return this.ctx.agents.map(a => a.name);
      },
      skillNames() {
        return this.ctx.skills.map(s => s.name);
      },
    },
    watch: {
      'sortByAgents': 'saveLocalSettings',
    },
    created() {
      this.loadLocalSettings();
    },
    methods: {
      saveLocalSettings() {
        this.ctx.saveSetting('sortByAgents', this.sortByAgents[0].key, 'name');
        this.ctx.saveSetting('sortDescAgents', this.sortByAgents[0].order, 'asc');
      },
      loadLocalSettings() {
        if (localStorage['settings.agentstudio.sortByAgents']) this.sortByAgents[0].key = localStorage['settings.agentstudio.sortByAgents'];
        if (localStorage['settings.agentstudio.sortDescAgents']) this.sortByAgents[0].order = localStorage['settings.agentstudio.sortDescAgents'];
      },
      chatWithAgentLink(agent) {
        return { name: 'assistant', query: { agent: agent.name } };
      },
      roleLabel(agent) {
        return agent.isOrchestrator ? this.i18n.agentStudioOrchestrator : this.i18n.agentStudioSpecialist;
      },
      delegateChoices(agent) {
        return this.ctx.agents.map(a => a.name).filter(n => n !== agent.name);
      },
      providerFor(selector) {
        const m = this.$root.resolveMappedModel(this.ctx.models, selector);
        return m ? m.adapter : '';
      },
      // A system agent's name, role, description and skills come from the built-in
      // definition, so only the fields an admin may change are written back.
      agentPayload(a) {
        if (a.isSystem) {
          return {
            name: a.name,
            enabled: !!a.enabled,
            model: a.modelSelector || '',
            canDelegateTo: a.canDelegateTo || [],
            persona: a.persona || '',
            maxConcurrentInstances: a.maxConcurrentInstances || 0,
          };
        }
        return {
          name: a.name,
          enabled: !!a.enabled,
          isOrchestrator: !!a.isOrchestrator,
          model: a.modelSelector || '',
          allowedSkills: a.allowedSkills || [],
          canDelegateTo: a.canDelegateTo || [],
          description: a.description || '',
          persona: a.persona || '',
          maxConcurrentInstances: a.maxConcurrentInstances || 0,
        };
      },
      // Rows are committed locally on a successful write so the table reflects the
      // change immediately; the server's push then reconciles them with what it merged.
      async persistAgent(agent, list) {
        // The URL names the row as stored; the body may rename it.
        const ok = await this.ctx.saveRow('agents', agent.id || agent.name, this.agentPayload(agent));
        if (ok) this.ctx.setAgents(list || this.ctx.agents.map(a => (a.id === agent.id ? agent : a)));
        return ok;
      },
      // Disabling the last enabled orchestrator would leave the grid with no entry
      // point for agentic chat; the backend refuses it too.
      canDisableAgent(agent) {
        if (!agent.isOrchestrator || !agent.enabled) return true;
        return this.ctx.agents.some(a => a.isOrchestrator && a.enabled && a.id !== agent.id);
      },
      async toggleAgentEnabled(agent) {
        if (agent.enabled && !this.canDisableAgent(agent)) {
          this.$root.showError(this.i18n.agentStudioLastOrchestrator);
          return;
        }
        await this.persistAgent(Object.assign({}, agent, { enabled: !agent.enabled }));
      },
      draftForAgent(agent) {
        return this.agentDrafts[agent.id] || agent;
      },
      // Expanding snapshots the row into a draft; collapsing without saving drops it.
      onToggleAgent(agent, toggleExpand, internalItem) {
        if (this.expandedAgents.includes(agent.id)) {
          delete this.agentDrafts[agent.id];
        } else {
          this.agentDrafts[agent.id] = JSON.parse(JSON.stringify(agent));
          if (!this.agentTabs[agent.id]) this.agentTabs[agent.id] = 'identity';
        }
        toggleExpand(internalItem);
      },
      agentDirty(item) {
        const draft = this.agentDrafts[item.id];
        if (!draft) return false;
        return JSON.stringify(this.agentPayload(draft)) !== JSON.stringify(this.agentPayload(item));
      },
      async saveAgent(agent) {
        const draft = this.agentDrafts[agent.id];
        if (!draft) return;
        if (this.ctx.renameCollides(draft, agent, this.ctx.agents)) {
          this.$root.showError(this.i18n.agentStudioDuplicateName);
          return;
        }
        const next = this.ctx.agents.map(a => (a.id === agent.id ? draft : a));
        if (await this.persistAgent(draft, next)) {
          this.expandedAgents = this.expandedAgents.filter(id => id !== agent.id);
          delete this.agentDrafts[agent.id];
        }
      },
      async removeAgent(agent) {
        if (agent.isSystem) return;
        if (await this.ctx.deleteRow('agents', agent.name)) {
          this.expandedAgents = this.expandedAgents.filter(id => id !== agent.id);
          delete this.agentDrafts[agent.id];
          // Mirrors the server's delegate-list cleanup.
          this.ctx.dropAgentReference('canDelegateTo', agent.name, this.ctx.agents.filter(a => a.id !== agent.id));
        }
      },
      dropDraftReference(field, name) {
        Object.values(this.agentDrafts).forEach(d => { d[field] = d[field].filter(n => n !== name); });
      },
      async duplicateAgent(agent) {
        const name = this.ctx.copyName(agent.name, this.ctx.agents.map(a => a.name));
        const copy = {
          id: name,
          name: name,
          isSystem: false,
          enabled: agent.enabled,
          isOrchestrator: agent.isOrchestrator,
          model: agent.model,
          modelSelector: agent.modelSelector,
          provider: agent.provider,
          description: agent.description,
          allowedSkills: (agent.allowedSkills || []).slice(),
          canDelegateTo: (agent.canDelegateTo || []).slice(),
          persona: agent.persona || '',
          maxConcurrentInstances: agent.maxConcurrentInstances || 0,
        };
        await this.persistAgent(copy, this.ctx.agents.concat([copy]));
      },
      showAddAgent() {
        this.newAgent = {
          name: '',
          isSystem: false,
          enabled: true,
          isOrchestrator: false,
          modelSelector: (this.ctx.models[0] && this.ctx.models[0].selector) || '',
          description: '',
          allowedSkills: [],
          canDelegateTo: [],
          // Existing agents that should be able to delegate to this one. Not part of
          // the agent itself; saving rewrites those agents' canDelegateTo.
          delegators: [],
          persona: '',
          maxConcurrentInstances: 0,
        };
        this.createAgentDialog = true;
      },
      async saveNewAgent() {
        const name = String(this.newAgent.name || '').trim();
        if (!name || this.ctx.nameTaken(name, this.ctx.agents.map(a => a.name))) {
          this.$root.showError(this.i18n.agentStudioDuplicateName);
          return;
        }
        const delegators = this.newAgent.delegators || [];
        const agent = Object.assign({}, this.newAgent, { id: name, name: name });
        delete agent.delegators;

        if (!await this.persistAgent(agent, this.ctx.agents.concat([agent]))) return;

        // Delegation lives on the delegating agent, so this edits them, not the new one.
        const failed = [];
        for (const delegator of delegators) {
          const row = this.ctx.agents.find(a => a.name === delegator);
          if (!row || row.canDelegateTo.includes(name)) continue;
          const updated = Object.assign({}, row, { canDelegateTo: row.canDelegateTo.concat([name]) });
          if (!await this.persistAgent(updated)) failed.push(delegator);
        }

        this.createAgentDialog = false;
        this.ctx.tab = 'agents';
        if (failed.length) {
          this.$root.showError(this.i18n.agentStudioDelegatorsFailed + ' ' + failed.join(', '));
        }
      },
    },
  },
});
