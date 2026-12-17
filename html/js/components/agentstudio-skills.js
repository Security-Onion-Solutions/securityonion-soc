// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

loadPageTemplate('component-agentstudio-skills', 'pages/agentstudio-skills.html');

// The Agent Studio's Skills tab; `ctx` is the Agent Studio page.
components.push({
  name: 'agentstudio-skills',
  component: {
    template: '#component-agentstudio-skills',
    inject: { ctx: { from: 'agentStudioCtx' } },
    data() { return {
      i18n: this.$root.i18n,
      createSkillDialog: false,
      newSkill: {},
      sortBySkills: [{ key: 'name', order: 'asc' }],
      expandedSkills: [],
      skillTabs: {},
      skillDrafts: {},
      skillHeaders: [
        { title: '', value: 'expand', sortable: false, width: '48px' },
        { title: this.$root.i18n.agentStudioSkill, value: 'name' },
        { title: this.$root.i18n.tools, value: 'tools', sortable: false },
        { title: this.$root.i18n.agentStudioUsedBy, value: 'usedBy', sortable: false },
        { title: this.$root.i18n.agentStudioEnabled, value: 'enabled', sortable: false, width: '110px' },
      ],
    }},
    watch: {
      'sortBySkills': 'saveLocalSettings',
    },
    created() {
      this.loadLocalSettings();
    },
    methods: {
      saveLocalSettings() {
        this.ctx.saveSetting('sortBySkills', this.sortBySkills[0].key, 'name');
        this.ctx.saveSetting('sortDescSkills', this.sortBySkills[0].order, 'asc');
      },
      loadLocalSettings() {
        if (localStorage['settings.agentstudio.sortBySkills']) this.sortBySkills[0].key = localStorage['settings.agentstudio.sortBySkills'];
        if (localStorage['settings.agentstudio.sortDescSkills']) this.sortBySkills[0].order = localStorage['settings.agentstudio.sortDescSkills'];
      },
      skillUsedBy(skillName) {
        return this.ctx.agents.filter(a => a.allowedSkills.includes(skillName)).map(a => a.name);
      },
      skillPayload(s) {
        if (s.isSystem) {
          return { name: s.name, enabled: !!s.enabled, persona: s.persona || '' };
        }
        return { name: s.name, enabled: !!s.enabled, tools: s.tools || [], persona: s.persona || '' };
      },
      async persistSkill(skill, list) {
        const ok = await this.ctx.saveRow('skills', skill.id || skill.name, this.skillPayload(skill));
        if (ok) this.ctx.setSkills(list || this.ctx.skills.map(s => (s.id === skill.id ? skill : s)));
        return ok;
      },
      async toggleSkillEnabled(skill) {
        await this.persistSkill(Object.assign({}, skill, { enabled: !skill.enabled }));
      },
      draftForSkill(skill) {
        return this.skillDrafts[skill.id] || skill;
      },
      onToggleSkill(skill, toggleExpand, internalItem) {
        if (this.expandedSkills.includes(skill.id)) {
          delete this.skillDrafts[skill.id];
        } else {
          this.skillDrafts[skill.id] = JSON.parse(JSON.stringify(skill));
          if (!this.skillTabs[skill.id]) this.skillTabs[skill.id] = 'tools';
        }
        toggleExpand(internalItem);
      },
      skillDirty(item) {
        const draft = this.skillDrafts[item.id];
        if (!draft) return false;
        return JSON.stringify(this.skillPayload(draft)) !== JSON.stringify(this.skillPayload(item));
      },
      async saveSkill(skill) {
        const draft = this.skillDrafts[skill.id];
        if (!draft) return;
        if (this.ctx.renameCollides(draft, skill, this.ctx.skills)) {
          this.$root.showError(this.i18n.agentStudioDuplicateName);
          return;
        }
        const next = this.ctx.skills.map(s => (s.id === skill.id ? draft : s));
        if (await this.persistSkill(draft, next)) {
          this.expandedSkills = this.expandedSkills.filter(id => id !== skill.id);
          delete this.skillDrafts[skill.id];
        }
      },
      async removeSkill(skill) {
        if (skill.isSystem) return;
        if (await this.ctx.deleteRow('skills', skill.name)) {
          this.ctx.setSkills(this.ctx.skills.filter(s => s.id !== skill.id));
          this.expandedSkills = this.expandedSkills.filter(id => id !== skill.id);
          delete this.skillDrafts[skill.id];
          this.ctx.dropAgentReference('allowedSkills', skill.name);
        }
      },
      async duplicateSkill(skill) {
        const name = this.ctx.copyName(skill.name, this.ctx.skills.map(s => s.name));
        const copy = {
          id: name,
          name: name,
          isSystem: false,
          enabled: skill.enabled,
          tools: (skill.tools || []).slice(),
          persona: skill.persona || '',
        };
        await this.persistSkill(copy, this.ctx.skills.concat([copy]));
      },
      showAddSkill() {
        this.newSkill = { name: '', isSystem: false, enabled: true, tools: [], persona: '' };
        this.createSkillDialog = true;
      },
      async saveNewSkill() {
        const name = String(this.newSkill.name || '').trim();
        if (!name || this.ctx.nameTaken(name, this.ctx.skills.map(s => s.name))) {
          this.$root.showError(this.i18n.agentStudioDuplicateName);
          return;
        }
        const skill = Object.assign({}, this.newSkill, { id: name, name: name });
        if (await this.persistSkill(skill, this.ctx.skills.concat([skill]))) {
          this.createSkillDialog = false;
          this.ctx.tab = 'skills';
        }
      },
    },
  },
});
