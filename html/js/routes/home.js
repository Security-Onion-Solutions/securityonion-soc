// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

loadPageTemplate('page-home', 'pages/home.html');

// Shown in this order. Text values are i18n keys; help is keyed by item state, with an optional default.
const HOME_CHECKLIST_ITEMS = [
  {
    id: 'grid', title: 'homeChecklistGrid', help: { done: 'homeChecklistGridDone', open: 'homeChecklistGridOpen' },
    link: '/grid', linkLabel: 'review', permissions: [],
  },
  {
    id: 'detections', title: 'homeChecklistDetections',
    help: { done: 'homeChecklistDetectionsDone', open: 'homeChecklistDetectionsOpen', unknown: 'homeChecklistDetectionsUnknown' },
    link: '/detections', linkLabel: 'review', permissions: [],
  },
  {
    id: 'twofactor', title: 'homeChecklistTotp', help: { default: 'homeChecklistTotpHelp' },
    link: '/settings?tab=security', linkLabel: 'homeChecklistSetUp', permissions: [],
  },
  {
    id: 'onionai', pro: true, title: 'homeChecklistOnionAi', help: { default: 'homeChecklistOnionAiHelp' },
    link: '/config?s=soc.config.server.client.assistant.enabled', linkLabel: 'homeChecklistSetUp',
    permissions: ['config/write', 'config/read'],
  },
  {
    id: 'agentic', pro: true, title: 'homeChecklistAgentic', help: { default: 'homeChecklistAgenticHelp' },
    link: '/config?s=soc.config.server.modules.assistant.agentic', linkLabel: 'homeChecklistSetUp',
    permissions: ['config/write', 'config/read'],
  },
  {
    id: 'alerttriage', pro: true, title: 'homeChecklistAlertTriage',
    help: { default: 'homeChecklistAlertTriageHelp', unknown: 'homeChecklistAlertTriageUnknown' },
    link: '/agentstudio?tab=automations&automation={id}', linkLabel: 'homeChecklistSetUp',
    permissions: ['config/write', 'config/read', 'assistant/read', 'automations/read'],
  },
];

const HOME_CHECKLIST_STATES = {
  done: { chip: 'homeChecklistDone', color: 'success', icon: 'fa-circle-check' },
  open: { chip: 'homeChecklistAskAdmin', color: 'warning', icon: 'fa-circle-exclamation' },
  pending: { chip: 'homeChecklistChecking', color: 'gray', icon: 'fa-hourglass-half' },
  unknown: { chip: 'statusUnknown', color: 'gray', icon: 'fa-circle-question' },
  'needs-agentic': { chip: 'homeChecklistNeedsAgentic', color: 'gray', icon: 'fa-circle-exclamation' },
};

// Kept between visits, so returning to Overview draws the cards in place while they refresh.
let homeCardData = {
  whatsNew: '',
  whatsNewLoaded: false,
  alertTriageEnabled: null,
  alertTriageFailed: false,
  alertTriageLoaded: false,
};

routes.push({ path: '/', name: 'home', component: {
  template: '#page-home',
  data() { return {
    i18n: this.$root.i18n,
    changeDetails: {},
    motd: "",
    ...homeCardData,
    showFullChecklist: false,
    // Copied from localStorage, which isn't reactive.
    hiddenVersion: null,
    hiddenNewsVersion: null,
  }},
  created() {
    this.hiddenVersion = localStorage['settings.home.checklistHiddenVersion'] || null;
    this.hiddenNewsVersion = localStorage['settings.home.newsHiddenVersion'] || null;
    this.loadChanges();
    this.loadWhatsNew();
    this.$root.loadParameters('assistant', this.loadAlertTriage);
  },
  beforeUnmount() {
    homeCardData = Object.fromEntries(Object.keys(homeCardData).map(key => [key, this[key]]));
  },
  watch: {
  },
  computed: {
    checklistItems() {
      return this.getChecklistItems();
    },
  },
  methods: {
    async loadChanges() {
      try {
        const response = await this.$root.createApi().get('motd.md?v=' + Date.now());
        if (response.data) {
          this.motd = response.data;
        }
      } catch (error) {
        this.$root.showError(error);
      }
    },
    async loadWhatsNew() {
      this.$root.startLoading();
      try {
        const response = await this.$root.createApi().get('whatsnew.md?v=' + Date.now());
        this.whatsNew = (response.data || '').trim();
      } catch (error) {
        this.$root.showError(error);
      } finally {
        this.whatsNewLoaded = true;
        this.$root.stopLoading();
      }
    },
    async loadAlertTriage(params) {
      if (!this.$root.isLicensed(this.$root.FEAT_OAI) || !params?.enabled || !params?.agentic ||
          !this.$root.userHasPerm('automations/read')) {
        this.alertTriageLoaded = true;
        return;
      }
      this.$root.startLoading();
      try {
        const response = await this.$root.papi.get('assistant/automations/' + encodeURIComponent(params.alertTriageAutomationId));
        this.alertTriageEnabled = response.data.enabled;
        this.alertTriageFailed = false;
      } catch (error) {
        this.alertTriageFailed = true;
        this.$root.showError(error);
      } finally {
        this.alertTriageLoaded = true;
        this.$root.stopLoading();
      }
    },
    // The news and Alert Triage results change the layout, so drawing before they arrive makes the cards jump.
    areCardsReady() {
      return this.$root.parametersLoaded && this.whatsNewLoaded && this.alertTriageLoaded;
    },
    getChecklistItemState(item) {
      const assistant = this.$root.parameters.assistant || {};
      const status = this.$root.statusByGridId[LOCAL_GRID_ID];
      let done = false;
      switch (item.id) {
        case 'onionai':
          done = assistant.enabled;
          break;
        case 'agentic':
          done = assistant.agentic;
          break;
        case 'alerttriage':
          if (!assistant.enabled || !assistant.agentic) return 'needs-agentic';
          if (!this.$root.userHasPerm('automations/read') || this.alertTriageFailed) return 'unknown';
          if (this.alertTriageEnabled === null) return 'pending';
          done = this.alertTriageEnabled;
          break;
        case 'twofactor':
          if (!this.$root.user) return 'pending';
          done = this.$root.user.totpStatus === 'enabled';
          break;
        case 'grid':
          if (!status?.grid) return 'pending';
          done = !this.$root.isGridUnhealthy(LOCAL_GRID_ID);
          break;
        case 'detections':
          if (!this.$root.detectionsEnabled) return 'unknown';
          if (!status?.detections) return 'pending';
          done = !this.$root.isGridDetectionsUnhealthy(LOCAL_GRID_ID);
          break;
      }
      return done ? 'done' : 'open';
    },
    getChecklistItems() {
      const automationId = encodeURIComponent(this.$root.parameters.assistant?.alertTriageAutomationId || '');
      const licensed = this.$root.isLicensed(this.$root.FEAT_OAI);
      return HOME_CHECKLIST_ITEMS.filter(item => licensed || !item.pro).map(item => {
        const state = this.getChecklistItemState(item);
        const canChange = item.permissions.every(permission => this.$root.userHasPerm(permission));
        return {
          id: item.id,
          pro: !!item.pro,
          state,
          title: this.i18n[item.title],
          help: this.i18n[item.help[state] || item.help.default] || '',
          link: state === 'open' && canChange ? item.link.replace('{id}', automationId) : null,
          linkLabel: this.i18n[item.linkLabel],
          chip: this.i18n[HOME_CHECKLIST_STATES[state].chip],
          color: HOME_CHECKLIST_STATES[state].color,
          icon: HOME_CHECKLIST_STATES[state].icon,
        };
      });
    },
    countChecklist(items) {
      const tally = state => items.filter(item => item.state === state).length;
      const unknown = tally('unknown');
      return { done: tally('done'), count: items.length - unknown, unknown };
    },
    formatChecklistProgress(items) {
      const { done, count } = this.countChecklist(items);
      return this.i18n.homeChecklistProgress.replace('{done}', done).replace('{count}', count);
    },
    getChecklistPercent(items) {
      const { done, count } = this.countChecklist(items);
      return count > 0 ? done / count * 100 : 0;
    },
    formatChecklistUncounted(items) {
      const { unknown } = this.countChecklist(items);
      return unknown > 0 ? this.i18n.homeChecklistNotCounted.replace('{count}', unknown) : '';
    },
    formatVersion(text) {
      return text.replace('{version}', this.$root.version);
    },
    isChecklistDone(items) {
      const { done, count } = this.countChecklist(items);
      return count > 0 && done === count;
    },
    // Items still being checked don't force the full list open, so a finished grid doesn't shift as status arrives.
    isChecklistSlim(items) {
      const { count } = this.countChecklist(items);
      return count > 0 && items.every(item => ['done', 'pending', 'unknown'].includes(item.state));
    },
    isChecklistCollapsed(items) {
      return this.isChecklistSlim(items) && !this.showFullChecklist;
    },
    getChecklistTitle(items) {
      if (this.isChecklistDone(items)) return this.formatVersion(this.i18n.homeChecklistAllDone);
      if (this.isChecklistSlim(items)) return this.i18n.homeChecklistCheckingTitle;
      return this.formatVersion(this.i18n.homeChecklistTitle);
    },
    isChecklistHidden() {
      return this.hiddenVersion === this.$root.version;
    },
    hideChecklist() {
      this.hiddenVersion = this.$root.version;
      localStorage['settings.home.checklistHiddenVersion'] = this.$root.version;
      this.focusAfterDismiss('newsTitle');
    },
    isNewsShown() {
      return !!this.whatsNew && this.hiddenNewsVersion !== this.$root.version;
    },
    hideNews() {
      this.hiddenNewsVersion = this.$root.version;
      localStorage['settings.home.newsHiddenVersion'] = this.$root.version;
      this.focusAfterDismiss('checklistTitle');
    },
    // The Dismiss button is gone, so keyboard focus needs somewhere to land. Scrolling to it would
    // put the top of the page behind the app bar.
    focusAfterDismiss(otherTitle) {
      this.$nextTick(() => (this.$refs[otherTitle] || this.$refs.motd)?.focus({ preventScroll: true }));
    },
  }
}});
