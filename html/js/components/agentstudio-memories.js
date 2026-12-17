// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

loadPageTemplate('component-agentstudio-memories', 'pages/agentstudio-memories.html');

// The Agent Studio's Memories tab; `ctx` is the Agent Studio page, whose header holds the scope and search filter.
components.push({
  name: 'agentstudio-memories',
  component: {
    template: '#component-agentstudio-memories',
    inject: { ctx: { from: 'agentStudioCtx' } },
    data() { return {
      i18n: this.$root.i18n,
      createMemoryDialog: false,
      newMemory: {},
      memories: [],
      memoryTotal: 0,
      memoryPage: 1,
      memoryItemsPerPage: 10,
      memoryDrafts: {},
      expandedMemories: [],
      memoryHeaders: [
        { title: '', value: 'expand', sortable: false, width: '48px' },
        { title: this.$root.i18n.agentStudioMemoryText, value: 'memoryText', sortable: false },
        { title: this.$root.i18n.agentStudioMemoryScope, value: 'scope', sortable: false, width: '140px' },
        { title: this.$root.i18n.owner, value: 'targetUserId', sortable: false },
        { title: this.$root.i18n.agentStudioMemoryRecalled, value: 'usageCount', sortable: false, width: '110px' },
        { title: this.$root.i18n.dateModified, value: 'updateTime', sortable: false, width: '180px' },
      ],
      scopeItems: [
        { title: this.$root.i18n.agentStudioMemoryScopeUser, value: 'user' },
        { title: this.$root.i18n.agentStudioMemoryScopeGlobal, value: 'global' },
      ],
    }},
    watch: {
      'memoryItemsPerPage': 'saveLocalSettings',
    },
    created() {
      this.loadLocalSettings();
    },
    methods: {
      saveLocalSettings() {
        this.ctx.saveSetting('memoryItemsPerPage', this.memoryItemsPerPage, 10);
      },
      loadLocalSettings() {
        if (localStorage['settings.agentstudio.memoryItemsPerPage']) this.memoryItemsPerPage = parseInt(localStorage['settings.agentstudio.memoryItemsPerPage']);
      },
      canEditMemory(mem) {
        if (mem.scope === 'global') return this.$root.userHasPerm('memory/write_global');
        if (mem.targetUserId === this.$root.user?.id) return this.$root.userHasPerm('memory/write_self');
        return this.$root.userHasPerm('memory/write_all');
      },
      // The current scope stays so a read-only view still shows it.
      memoryScopeItems(mem) {
        return this.scopeItems.filter(item => item.value === mem.scope
          || (item.value === 'user' && this.$root.userHasPerm('memory/write_self'))
          || (item.value === 'global' && this.$root.userHasPerm('memory/write_global')));
      },
      // v-data-table-server reports paging through options; a search is submitted
      // explicitly because every one of them costs an embedding call.
      onMemoryOptions(options) {
        this.memoryPage = options.page;
        this.memoryItemsPerPage = options.itemsPerPage;
        this.loadMemories();
      },
      onMemoryFilterChanged() {
        this.memoryPage = 1;
        this.loadMemories();
      },
      async loadMemories() {
        if (!this.ctx.memoryEnabled) return;
        this.$root.startLoading();
        try {
          const response = await this.$root.papi.get('assistant/memories', {
            params: {
              scope: this.ctx.memoryScope,
              q: this.ctx.memorySearch || '',
              limit: this.memoryItemsPerPage,
              offset: (this.memoryPage - 1) * this.memoryItemsPerPage,
            },
          });
          const results = response.data || {};
          this.memories = results.memories || [];
          this.memoryTotal = results.total || 0;
          this.memoryDrafts = {};
          this.expandedMemories = [];
        } catch (error) {
          this.$root.showError(error);
        } finally {
          this.$root.stopLoading();
        }
      },
      memoryPayload(mem) {
        return {
          memoryText: mem.memoryText || '',
          scope: mem.scope === 'global' ? 'global' : 'user',
          targetUserId: mem.scope === 'global' ? '' : (mem.targetUserId || ''),
        };
      },
      draftForMemory(mem) {
        return this.memoryDrafts[mem.id] || mem;
      },
      onToggleMemory(mem, toggleExpand, internalItem) {
        if (this.expandedMemories.includes(mem.id)) {
          delete this.memoryDrafts[mem.id];
        } else {
          this.memoryDrafts[mem.id] = JSON.parse(JSON.stringify(mem));
        }
        toggleExpand(internalItem);
      },
      memoryDirty(mem) {
        const draft = this.memoryDrafts[mem.id];
        if (!draft) return false;
        return JSON.stringify(this.memoryPayload(draft)) !== JSON.stringify(this.memoryPayload(mem));
      },
      memoryOwner(mem) {
        return mem.scope === 'global' ? this.i18n.all : (mem.targetUserId || '');
      },
      memoryLastRecalled(mem) {
        return mem.lastUsedAt ? this.$root.formatDateTime(mem.lastUsedAt) : this.i18n.agentStudioMemoryNeverRecalled;
      },
      async saveMemory(mem) {
        const draft = this.memoryDrafts[mem.id];
        if (!draft) return;
        if (!String(draft.memoryText || '').trim()) {
          this.$root.showError(this.i18n.agentStudioMemoryTextRequired);
          return;
        }
        this.$root.startLoading();
        try {
          await this.$root.papi.put('assistant/memories/' + encodeURIComponent(mem.id), this.memoryPayload(draft));
          await this.loadMemories();
        } catch (error) {
          this.$root.showError(error);
        } finally {
          this.$root.stopLoading();
        }
      },
      async removeMemory(mem) {
        this.$root.startLoading();
        try {
          await this.$root.papi.delete('assistant/memories/' + encodeURIComponent(mem.id));
          await this.loadMemories();
        } catch (error) {
          this.$root.showError(error);
        } finally {
          this.$root.stopLoading();
        }
      },
      showAddMemory() {
        const scope = this.$root.userHasPerm('memory/write_self') ? 'user' : 'global';
        this.newMemory = { memoryText: '', scope, targetUserId: '' };
        this.createMemoryDialog = true;
      },
      async saveNewMemory() {
        if (!String(this.newMemory.memoryText || '').trim()) {
          this.$root.showError(this.i18n.agentStudioMemoryTextRequired);
          return;
        }
        this.$root.startLoading();
        try {
          await this.$root.papi.post('assistant/memories', this.memoryPayload(this.newMemory));
          this.createMemoryDialog = false;
          this.ctx.tab = 'memories';
          this.memoryPage = 1;
          await this.loadMemories();
        } catch (error) {
          this.$root.showError(error);
        } finally {
          this.$root.stopLoading();
        }
      },
    },
  },
});
