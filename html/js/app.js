// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

const routes = [];
const components = [];
const iconSets = [];
const templatePromises = [];
const directives = [];
const rootMethods = [];

const LICENSE_STATUS_ACTIVE = "active";
const LICENSE_STATUS_EXCEEDED = "exceeded";
const LICENSE_STATUS_EXPIRED = "expired";
const LICENSE_STATUS_INVALID = "invalid";
const LICENSE_STATUS_PENDING = "pending";
const LICENSE_STATUS_UNPROVISIONED = "unprovisioned";

const ASSISTANT_STATUS_FAULT = "fault";

const SECURITYONION_PRO = "Security Onion Pro";

const LICENSE_EXPIRES_SOON_DAYS = 45;

const SUBGRID_DISABLED_ROUTES = ['home','settings','assistant','aimetrics','agentmonitor','agentstudio'];
const LOCAL_GRID_ID = ''

const USER_PASSWORD_LENGTH_MIN = 8;
const USER_PASSWORD_LENGTH_MAX = 72;
const USER_PASSWORD_INVALID_RX = /["'$&!]/;

const MAX_OVERRIDE_NOTE_LENGTH = 150;

// Long enough for the browser to publish the cleared live region before the new text lands.
const ANNOUNCE_DELAY_MS = 100;
const ANNOUNCEMENT_REGION_IDS = ['alert-announcement', 'status-announcement'];
const ANNOUNCEMENT_REGIONS = { error: 'alertAnnouncement', warning: 'alertAnnouncement', info: 'statusAnnouncement', tip: 'statusAnnouncement' };

// Markdown can carry untrusted text, so nothing in it may fetch a URL on render.
const MARKDOWN_PURIFY_CONFIG = {
  USE_PROFILES: { html: true },
  FORBID_TAGS: ['audio', 'video', 'source', 'track', 'picture', 'input'],
  FORBID_ATTR: ['style', 'srcset', 'background', 'poster', 'ping'],
};

const SYSTEM_USER_ID = '00000000-0000-0000-0000-000000000000';
const AGENT_USER_ID = '00000000-0000-0000-0000-000000000001';

function moveAriaToPrismTextarea(wrapperEl) {
  const textarea = wrapperEl.querySelector('.prism-editor__textarea');
  if (!textarea) return;
  ['aria-label', 'aria-labelledby', 'aria-describedby'].forEach((attr) => {
    const value = wrapperEl.getAttribute(attr);
    if (value) {
      textarea.setAttribute(attr, value);
      wrapperEl.removeAttribute(attr);
    }
  });
}

if (typeof global !== 'undefined') {
  global.routes = routes;
  global.components = components;
  global.iconSets = iconSets;
  global.templatePromises = templatePromises;
  global.directives = directives;
  global.rootMethods = rootMethods;
  global.MAX_OVERRIDE_NOTE_LENGTH = MAX_OVERRIDE_NOTE_LENGTH;
  global.LOCAL_GRID_ID = LOCAL_GRID_ID;
}

$(document).ready(function () {
  Promise.all(templatePromises).then(() => {
    const _i18n = i18n.getLocalizedTranslations(navigator.language);
    
    let iSets = {};
    for (const iconSet of iconSets) {
      const comp = Vue.defineComponent(iconSet.component);
      iSets[iconSet.name] = { component: comp };
    }

    const vuetify = Vuetify.createVuetify({
      defaults: {
        VCheckbox: {
          trueIcon: 'mb-1 fa-square-check',
          falseIcon: 'mb-1 fa-regular fa-square',
          indeterminateIcon: 'mb-1 fa-square-minus'
        },
        VChip: {
          closeIcon: 'fa-xmark va-baseline',
        },
        VCombobox: {
          menuIcon: 'fas fa-caret-down',
          variant: 'outlined',
        },
        VDataTable: {
          firstIcon: 'fa-backward-step',
          prevIcon: 'fa-chevron-left',
          nextIcon: 'fa-chevron-right',
          lastIcon: 'fa-forward-step',
        },
        VDataTableServer: {
          firstIcon: 'fa-backward-step',
          prevIcon: 'fa-chevron-left',
          nextIcon: 'fa-chevron-right',
          lastIcon: 'fa-forward-step',
        },
        VFileInput: {
          prependIcon: 'fa-paperclip',
          variant: 'outlined',
        },
        VIcon: {
          class: 'fa',
        },
        VSelect: {
          variant: 'outlined',
          density: 'compact',
          menuIcon: 'fas fa-caret-down',
        },
        VSwitch: {
          color: 'primary'
        },
        VTextarea: {
          variant: 'outlined',
          density: 'compact',
        },
        VTextField: {
          variant: 'outlined',
          density: 'compact',
          clearIcon: 'fas fa-circle-xmark',
        },
        VToolbar: {
          class: 'theme-background-lighten-1',
        },
        VTreeview: {
          collapseIcon: '',
          expandIcon: 'fas fa-caret-right',
        },
      },
      icons: {
        defaultSet: 'fa',
        sets: {
          fa: {
            component: Vuetify.components.VClassIcon,
          },
          ...iSets,
        }
      },
      theme: {
        defaultTheme: 'dark',
        variations: {
          colors: ['primary', 'secondary', 'drawer_background', 'background'],
          lighten: 3,
          darken: 3,
        },
        themes: {
          light: {
            dark: false,
            colors: {
              success: '#3A833C',
              altsuccess: '#337436',
              primary: '#0B78D0',
              altprimary: '#0968B4',
              secondary: '#424242',
              altsecondary: '#424242',
              info: '#0B78D0',
              altinfo: '#0A68B6',
              warning: '#fb8c00',
              altwarning: '#AB4900',
              'on-warning': '#000000',
              'on-altwarning': '#ffffff',
              error: '#EB0000',
              alterror: '#C90000',
              amber: '#6B6B00',
              altcyan: '#00717F',
              altteal: '#2F716B',
              nav_background: '#000000',
              nav_background_link: '#039FDD',
              nav: '#ffffff',
              table_background: '#fafafa',
              drawer_background: '#f0f0f0',
              background: '#ffffff',
              text: '#000000',
              icon: '#7f7f7f',
              button_icon_color: '#ffffff',
              row_stripe: '#e6e6e6',
              row_hover: '#e2e2e2',
              text_button: '#e4e4e4',
            },
          },
          dark: {
            dark: true,
            colors: {
              success: '#3A833C',
              altsuccess: '#5AB65B',
              primary: '#007CAD',
              altprimary: '#03ADEF',
              secondary: '#2C3347',
              altsecondary: '#97A1BF',
              info: '#0B78D0',
              altinfo: '#4AA9F6',
              warning: '#fb8c00',
              altwarning: '#fb8c00',
              'on-warning': '#000000',
              'on-altwarning': '#000000',
              error: '#EB0000',
              alterror: '#FF7676',
              amber: '#ffc107',
              altcyan: '#00BCD4',
              altteal: '#4DB6AC',
              nav_background: '#000000',
              nav_background_link: '#039FDD',
              nav: '#ffffff',
              table_background: '#222a3f',
              drawer_background: '#252B3B',
              background: '#0B1019',
              text: '#ffffff',
              icon: '#8893A6',
              button_icon_color: '#ffffff',
              row_stripe: '#2d2d2d',
              row_hover: '#2a3452',
              text_button: '#3f4452',
            },
          },
        },
      },
    });
    const router = VueRouter.createRouter({ routes, history: VueRouter.createWebHashHistory() });

    const comp = {
      el: '#app',
      router: router,
      data: () => {
        return {
          timestamp: Date.now(),
          theme: Vuetify.useTheme(),
          i18n: _i18n,
          loading: false,
          loadingCancelCallback: null,
          error: false,
          warning: false,
          info: false,
          tip: false,
          disclaimer: false,
          errorMessage: "",
          warningMessage: "",
          infoMessage: "",
          tipMessage: "",
          alertAnnouncement: "",
          statusAnnouncement: "",
          announceTimers: {},
          announcedBanners: {},
          disclaimerMessage: "",
          disclaimerTitle: "",
          disclaimerClose: "",
          disclaimerStorageKey: "",
          tipTimeout: 6000,
          currentTipTimeout: 6000,
          warningTimeout: 30000,
          errorTimeout: 120000,
          toolbar: null,
          notificationMenu: false,
          notificationShowDismissed: false,
          notifications: [],
          notificationsTruncated: false,
          expandedNotifications: {},
          unreadCount: 0,
          lastLoadedNotificationGridId: LOCAL_GRID_ID,
          notificationAudits: {},
          notificationToast: false,
          notificationToastTitle: '',
          notificationToastSeverity: 'info',
          notificationToastTimeout: 5000,
          wsUrl: (location.protocol == 'https:' ? 'wss://' : 'ws://') + location.host + location.pathname + 'ws',
          apiUrl: location.origin + location.pathname + 'api/',
          authUrl: '/auth/self-service/',
          settingsUrl: null,
          version: '0.0.0',
          elasticVersion: '0.0.0',
          timezones: [],
          papi: null,
          connectionTimeout: 300000,
          wsConnectionTimeout: 15000,
          socket: null,
          subscriptions: [],
          parameters: {},
          parametersLoaded: false,
          parameterCallback: null,
          parameterSection: null,
          chartsInitialized: false,
          editorInitialized: false,
          mermaidInitialized: false,
          tools: [],
          casesEnabled: false,
          detectionsEnabled: false,
          notificationsStarted: false,
          assistantStatus: null,
          showNotificationOptions: false,
          alarmStates: [],
          alarmStatesLoaded: false,
          subtitle: '',
          connected: false,
          reconnecting: false,
          users: [],
          cacheRefreshIntervalMs: 300000,
          loadServerSettingsTime: 0,
          lastAgenticParamsJson: null,
          user: null,
          permissions: [],
          username: '',
          maximizedParent: null,
          maximizedOrigWidth: null,
          maximizedOrigHeight: null,
          maximizedCancelFn: null,
          licenseKey: null,
          licenseStatus: null,
          ip2host: {},
          securitySettingsAlreadyChecked: false,
          forceUserOtp: false,
          subgrids: [],
          gridInfo: {},
          selectedGridId: LOCAL_GRID_ID,
          subgridSelectorEnabled: false,
          statusByGridId: {},
          exportNodeId: null,
          customReports: {},
          FEAT_RPT: 'rpt',
          FEAT_TTR: 'ttr',
          FEAT_OAI: 'oai',
          FEAT_NTF: 'ntf',
          SYSTEM_USER_ID: SYSTEM_USER_ID,
          AGENT_USER_ID: AGENT_USER_ID,
          validators: {
            required: value => !!value || _i18n.required,
            email: value => {
              if (!value) return true;
              const v = typeof value === 'string' ? value.trim() : String(value);
              
              return /^([^@\s<>]+@[^@\s<>]+\.[^@\s<>]+|[^<]*<[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+>)$/.test(v) || _i18n.invalidEmail;
            },
            url: value => {
              if (!value) return true;
              const v = typeof value === 'string' ? value.trim() : String(value);
              try {
                const parsed = new URL(v);
                return ((parsed.protocol === 'http:' || parsed.protocol === 'https:') && Boolean(parsed.host)) || _i18n.invalidUrl;
              } catch (e) {
                return _i18n.invalidUrl;
              }
            },
            number: value => (!isNaN(+value) && Number.isInteger(parseFloat(value))) || _i18n.required,
            hours: value => (!value || /^\d{1,4}(\.\d{1,4})?$/.test(value)) || _i18n.invalidHours,
            shortLengthLimit: value => (value.length < 100) || _i18n.required,
            longLengthLimit: value => (encodeURI(value).split(/%..|./).length - 1 < 10000000) || _i18n.required,
            noteLengthLimit: value => (value.length <= MAX_OVERRIDE_NOTE_LENGTH) || _i18n.ruleMaxLen,
            fileNotEmpty: value => (value == null || value.size > 0) || _i18n.fileEmpty,
            fileRequired: value => (value != null && value.length != 0) || _i18n.required,
            cidrFormat: value => (!value ||
              /^!?\$[a-z_][a-z0-9_]*$/i.test(value) ||
              /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\/(3[0-2]|[12]\d|\d)$/.test(value) ||
              /^((([0-9a-f]{1,4}:){7}([0-9a-f]{1,4}|:))|(([0-9a-f]{1,4}:){6}(:[0-9a-f]{1,4}|((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))|(([0-9a-f]{1,4}:){5}(((:[0-9a-f]{1,4}){1,2})|:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))|(([0-9a-f]{1,4}:){4}(((:[0-9a-f]{1,4}){1,3})|((:[0-9a-f]{1,4})?:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(([0-9a-f]{1,4}:){3}(((:[0-9a-f]{1,4}){1,4})|((:[0-9a-f]{1,4}){0,2}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(([0-9a-f]{1,4}:){2}(((:[0-9a-f]{1,4}){1,5})|((:[0-9a-f]{1,4}){0,3}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(([0-9a-f]{1,4}:){1}(((:[0-9a-f]{1,4}){1,6})|((:[0-9a-f]{1,4}){0,4}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(:(((:[0-9a-f]{1,4}){1,7})|((:[0-9a-f]{1,4}){0,5}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:)))(%.+)?\s*(\/([0-9]|[1-9][0-9]|1[0-1][0-9]|12[0-8]))$/i.test(value)
            ) || _i18n.invalidCidrOrVar,
            lowercase: value => !value || value.toLowerCase() == value || _i18n.lowercaseRequired,
            minPassLen: value => (!value || value.length >= USER_PASSWORD_LENGTH_MIN) || _i18n.ruleMinLen,
            maxPassLen: value => (!value || value.length <= USER_PASSWORD_LENGTH_MAX) || _i18n.ruleMaxLen,
            badPassChars: value => (!value || !value.match(USER_PASSWORD_INVALID_RX)) || _i18n.rulePassBadChars,
            minLength: limit => value => (value && value.length >= limit) || _i18n.ruleMinLen,
            maxLength: limit => value => (!value || value.length < limit) || _i18n.ruleMaxLen,
            minValue: limit => value => (value !== '' && value != null && +value >= limit) || _i18n.ruleMinValue.replace('{limit}', limit),
            maxValue: limit => value => (value !== '' && value != null && +value <= limit) || _i18n.ruleMaxValue.replace('{limit}', limit),
            fileSizeLimit: (maxBytes, formatFn) => value =>
              (value == null || value.size < maxBytes) || _i18n.fileTooLarge.replace("{maxUploadSizeBytes}", formatFn(maxBytes)),
            matches: expected => value => (!!value && value == expected) || _i18n.passwordMustMatch,
          },
          ruleValidators: {
            sigma: [
              { pattern: /^id:\s*[^$]+?$/m, message: _i18n.invalidDetectionElastAlertMissingID, match: false },
            ],
            suricata: [
              { pattern: /\n/, message: _i18n.invalidDetectionSuricataNewLine, match: true },
              { pattern: /sid:\s?(["']?)\d+\1;/, message: _i18n.invalidDetectionSuricataMissingSID, match: false },
            ],
            yara: [
              { pattern: /^rule\s+{/i, message: _i18n.invalidDetectionStrelkaMissingRuleName, match: true },
              { pattern: /^rule\s+[a-zA-Z_][a-zA-Z0-9_]*/i, message: _i18n.invalidDetectionStrelkaInvalidRuleName, match: false },
              { pattern: /condition\s*:/i, message: _i18n.invalidDetectionStrelkaMissingCondition, match: false },
            ],
          },
        }
      },
      watch: {
        '$vuetify.theme.current.dark': 'saveTheme',
        'toolbar': 'saveToolbar',
        '$route': [
          'onLocationUpdated',
          'closeDisclaimerOnNav'
        ],
        'selectedGridId': 'onGridSelected',
        'error': 'clearClosedAnnouncements',
        'warning': 'clearClosedAnnouncements',
        'info': 'clearClosedAnnouncements',
        'tip': 'clearClosedAnnouncements',
      },
      methods: {
        ...Object.assign({}, ...rootMethods),
        hasEnabledTools() {
          return this.tools.some(tool => tool.enabled);
        },
        getMetricsUrl() {
          for (var i = 0; i < this.tools.length; i++) {
            const tool = this.tools[i];
            if (tool.name == "toolInfluxDb") {
              return tool.link;
            }
          }
          return "/";
        },
        target(def) {
          if (localStorage['settings.flags.testing'] === 'true') {
            return "_self";
          }
          return def;
        },
        onGridSelected() {
          const params = { ...this.$route.query };
          params.gridId = this.selectedGridId;
          this.$router.push({ path: this.$route.path, query: params });
          if (typeof this.isLicensed === 'function' && this.isLicensed(this.FEAT_NTF) && this.notificationsStarted) {
            this.notifications = [];
            this.notificationsTruncated = false;
            this.unreadCount = 0;
            this.lastLoadedNotificationGridId = this.selectedGridId || LOCAL_GRID_ID;
            if (typeof this.loadUnreadCount === 'function') {
              this.loadUnreadCount();
            }
            if (this.notificationMenu && typeof this.loadNotifications === 'function') {
              this.loadNotifications();
            }
          }
        },
        checkSubgridSelectorEnabled(loc) {
          if (SUBGRID_DISABLED_ROUTES.includes(loc.name)) {
            this.selectedGridId = LOCAL_GRID_ID;
            this.subgridSelectorEnabled = false;
          } else {
            this.subgridSelectorEnabled = true;
          }
          return this.subgridSelectorEnabled;
        },
        onLocationUpdated(newLocation, oldLocation) {
          if (!this.checkSubgridSelectorEnabled(newLocation)) return;
          const gridId = newLocation.query['gridId'];
          if (typeof gridId === 'string') {
            this.selectedGridId = gridId;
          }
        },
        formatActionContent(content, event, field, value, uriEncode = true) {
          if (!content) return null;

          content = this.replaceActionVar(content, "eventId", event["soc_id"], uriEncode)
          content = this.replaceActionVar(content, "field", field, uriEncode)
          content = this.replaceActionVar(content, "value", value, uriEncode)
          content = this.replaceActionVar(content, "eventJson", JSON.stringify(event))
          content = this.replaceActionVar(content, "gridId", this.selectedGridId, uriEncode)

          const fields = this.getDynamicActionFieldNames(content);
          const route = this;
          if (fields && fields.length > 0) {
            fields.forEach(function(field) {
              value = event[field];
              content = route.replaceActionVar(content, ":" + field, value, uriEncode)
            });
          }
          return content;
        },
        performAction(event, action) {
          if (action && !action.background) return true;
          const options = action.options ? action.options : { mode: 'no-cors' };
          options.method = action.method;
          if (action.method != 'GET') {
            options.body = action.bodyFormatted;
          }
          action.target = localStorage['settings.flags.testing'] !== 'true' ? action.target : '_self';
          const route = this;
          fetch(action.linkFormatted, options)
          .then(data => {
            var link = action.backgroundSuccessLinkFormatted;
            if (link) {
              if (data.status != null) {
                link = route.replaceActionVar(link, "responseCode", data.status, true)
              }
              if (data.statusText != null) {
                link = route.replaceActionVar(link, "responseStatus", data.statusText, true)
              }
              window.open(link, action.target);
            } else {
              route.$root.showTip(route.i18n.actionSuccess + route.$root.localizeMessage(action.name));
            }
          })
          .catch((error) => {
            var link = action.backgroundFailureLinkFormatted;
            if (link) {
              link = route.replaceActionVar(link, "error", error.message, true)
              window.open(link, action.target);
            } else {
              route.$root.showTip(route.i18n.actionFailure + route.$root.localizeMessage(action.name));
            }
          });
          return true;
        },
        base64encode(content) {
          try {
            content = btoa(content);
          } catch (e) {
            console.log("Failed to base64 encode content: " + e);
          }
          return content;
        },
        escape(content) {
          if (content.replace) {
            try {
              content = content.replace(/\\/g, "\\\\");
              content = content.replace(/\"/g, "\\\"");
            } catch (e) {
              console.log("Failed to escape content: " + e);
            }
          }
          return content
        },
        processAncestors(content) {
          content = content.toString();
          if (content.replace) {
            try {
              content = content.replace(/,/g, "\" OR process.entity_id:\"");
            } catch (e) {
              console.log("Failed to set process ancestors for content: " + e);
            }
          }
          return content
        },
        automationRunInFlight(run) {
          return !!run && ['queued', 'running'].includes(run.state);
        },
        automationRunStopping(run) {
          return this.automationRunInFlight(run) && !!run.stoppedBy;
        },
        // Names the run, so one that ended or was replaced since the page loaded isn't stopped instead.
        stopAutomationRun(automationId, runId, disable) {
          return this.papi.post('assistant/automations/' + encodeURIComponent(automationId) + '/runs/' + encodeURIComponent(runId) + '/stop', { disable });
        },
        // Removes the runs a page asked to stop that are no longer in flight, returning their names to announce.
        takeClosedStopRequests(stopRequested, inFlightRunIds) {
          const closed = [];
          for (const runId of Object.keys(stopRequested)) {
            if (inFlightRunIds.includes(runId)) continue;
            closed.push(stopRequested[runId]);
            delete stopRequested[runId];
          }
          return closed;
        },
        replaceActionVar(content, field, value, uriEncode) {
          if (value === undefined || value == null) return content;

          var encode = function(input) {
            if (uriEncode) {
              return encodeURIComponent(input);
            }
            return input;
          };

          content = content.replaceAll("{" + field + "}", encode(value));
          if (content.indexOf("{" + field + "|base64}") !== -1)
            content = content.replaceAll("{" + field + "|base64}", encode(this.base64encode(value)));
          content = content.replaceAll("{" + field + "|escape}", encode(this.escape(value)));
          if (content.indexOf("{" + field + "|escape|base64}") !== -1)
            content = content.replaceAll("{" + field + "|escape|base64}", encode(this.base64encode(this.escape(value))));
          content = content.replaceAll("{" + field + "|processAncestors}", encode(this.processAncestors(value)));
          return content;
        },
        copyToClipboard(data, style) {
          // Convert entire item into text
          if (style == 'json') {
            data = JSON.stringify(data);
          } else if (style == 'kvp') {
            var text = "";
            for (const prop in data) {
              text += prop + ": " + data[prop] + "\n";
            }
            data = text;
          }

          navigator.clipboard.writeText(data);
        },
        findEligibleActionLinkForEvent(action, event) {
          if (action && action.links) {
            for (var idx = 0; idx < action.links.length; idx++) {
              const link = action.links[idx];

              if (this.isActionLinkEligibleForEvent(link, event)) {
                return link;
              }
            }
          }
          return null;
        },
        isActionLinkEligibleForEvent(link, event) {
          var eligible = true;
          eligible &= (link.indexOf("{eventId}") == -1 || event['soc_id']);
          const fields = this.getDynamicActionFieldNames(link);
          if (fields && fields.length > 0) {
            fields.forEach(function(field) {
              value = event[field];
              eligible &= value != undefined && value != null;
            });
          }
          return eligible;
        },
        getDynamicActionFieldNames(url) {
          const fields = [];
          const matches = url.matchAll(/\{:([@a-zA-Z0-9_.]+?)(\|.*?)?\}/g);
          for (const match of matches) {
            if (match.length > 1) {
              fields.push(match[1]);
            }
          }
          return fields;
        },
        log(msg) {
          console.log(moment().format() + " | " + msg);
        },
        redirectIfAuthCompleted() {
          if (!location.pathname.startsWith("/login")) {
            destUri = this.getCookie("AUTH_REDIRECT");
            if (destUri) {
              this.deleteCookie("AUTH_REDIRECT");
              if (destUri != "/" &&
                  !destUri.includes(".?v=") &&
                  !destUri.endsWith(".ico") &&
                  !destUri.endsWith(".js") &&
                  !destUri.endsWith(".css") &&
                  !destUri.endsWith(".png") &&
                  !destUri.endsWith(".svg") &&
                  !destUri.endsWith(".jpg") &&
                  !destUri.endsWith(".gif")) {
                this.log("Redirecting to auth destination: " + destUri);
                location.pathname = destUri;
                return true;
              }
            }
          }
          return false;
        },
        redirectRoute() {
          const redirectPage = this.getRedirectPage();
          if (redirectPage) {
            location.hash = '#' + redirectPage;
            this.removeSearchParam('r');
          }
        },
        isLicenseExpiringSoon() {
          if (this.licenseStatus == LICENSE_STATUS_ACTIVE && this.licenseKey.expiration) {
            const now = Date.now();
            const exp = Date.parse(this.licenseKey.expiration);
            const timeToExpirationMs = exp - now;
            const minTimeToExpirationMs = LICENSE_EXPIRES_SOON_DAYS * 24 * 60 * 60 * 1000;
            return timeToExpirationMs < minTimeToExpirationMs;
          }
          return false;
        },
        async loadServerSettings(background) {
          // This version element ensures we're passed the login screen.
          if (document.getElementById("version")) {
            const now = Date.now()
            if (now - this.loadServerSettingsTime > this.cacheRefreshIntervalMs) {
              this.loadServerSettingsTime = now;
              try {
                // Do not allow subgrid override for this API call.
                const response = await this.papi.get('info', {params: { gridId: LOCAL_GRID_ID}});
                if (response) {
                  this.papi.defaults.headers.common['X-Srv-Token'] = response.data.srvToken;
                  this.version = response.data.version;
                  this.mgmtMac = response.data.mgmtMac;
                  this.license = response.data.license;
                  this.licenseKey = response.data.licenseKey;

                  // Fill in empty data for older licenses
                  if (this.licenseKey && !this.licenseKey.subgrids) {
                    this.licenseKey.subgrids = 0;
                  }

                  this.licenseStatus = response.data.licenseStatus;

                  if (this.licenseStatus == LICENSE_STATUS_EXCEEDED) {
                    this.showWarning(this.i18n.licenseExceeded);
                  } else if (this.licenseStatus == LICENSE_STATUS_PENDING) {
                    this.showWarning(this.i18n.licensePending);
                  } else if (this.licenseStatus == LICENSE_STATUS_EXPIRED) {
                    this.showWarning(this.i18n.licenseExpired);
                  } else if (this.licenseStatus == LICENSE_STATUS_INVALID) {
                    this.showWarning(this.i18n.licenseInvalid);
                  }
                  this.parameters = response.data.parameters;
                  this.elasticVersion = response.data.elasticVersion;
                  this.timezones = response.data.timezones;
                  this.subgrids = response.data.subgrids;
                  this.exportNodeId = response.data.parameters.exportNodeId;
                  this.customReports = response.data.customReports;
                  // We have to subscribe to this websocket event in order to update the client Params initially provided
                  // by the /api/info response. This is unique to agentic params because agentic params can change on
                  // the fly via the AgentStudio, whereas other config changes currently require a SOC restart to take effect.
                  // If we didn't do this then navigating to Grid and back to OnionAI, for example, would revert to showing the old models.
                  this.subscribe('assistant:agentic', this.updateAgenticParams);

                  this.permissions = response.data.permissions;
                  this.user = await this.getUserById(response.data.userId);
                  if (this.user) {
                    this.username = this.user.email;
                  }
                  this.notificationsStarted = !!response.data.notificationsStarted;
                  this.assistantStatus = response.data.assistantStatus;
                  this.setFavicon();
                  this.updateTitle();
                  if (!this.alarmStatesLoaded) {
                    this.loadAlarmStates();
                  }
                  this.handleServerInfoNotifications(response.data);

                  if (this.parameterCallback != null) {
                    this.parameterCallback(this.parameters[this.parameterSection]);
                    this.parameterCallback = null;
                  }
                  this.parametersLoaded = true;
                  // Heals a push missed while the websocket was down, but only when the
                  // params actually differ from what subscribers already have.
                  const agenticJson = JSON.stringify(this.parameters.assistant || null);
                  if (agenticJson !== this.lastAgenticParamsJson) {
                    this.lastAgenticParamsJson = agenticJson;
                    this.publish('assistant:agentic', this.parameters.assistant);
                  }
                  if (this.parameters.webSocketTimeoutMs > 0) {
                    this.wsConnectionTimeout = this.parameters.webSocketTimeoutMs;
                  }
                  if (this.parameters.apiTimeoutMs > 0) {
                    this.connectionTimeout = this.parameters.apiTimeoutMs;
                  }
                  if (this.parameters.cacheExpirationMs > 0) {
                    this.cacheRefreshIntervalMs = this.parameters.cacheExpirationMs;
                  }
                  if (this.parameters.tipTimeoutMs > 0) {
                    this.tipTimeout = this.parameters.tipTimeoutMs;
                  }
                  if (this.parameters.tools && this.parameters.tools.length > 0) {
                    this.tools = this.parameters.tools;
                    if (this.parameters.inactiveTools) {
                      const inactive = this.parameters.inactiveTools;
                      for (var i = 0; i < this.tools.length; i++) {
                        const tool = this.tools[i];
                        tool.enabled = !inactive.includes(tool.name);
                      }
                    }
                  }
                  this.casesEnabled = this.parameters.casesEnabled;
                  this.detectionsEnabled = this.parameters.detectionsEnabled;

                  this.checkUserSecuritySettings(response.data);

                  this.subscribe("status", this.updateStatus);
                  this.subscribe('notification', this.handleIncomingNotification);
                  this.subscribe('alarm:state', this.onAlarmStateUpdate);
                  this.subscribe('alarm:delete', this.onAlarmDelete);
                  this.subscribe('alarm:states-reset', this.onAlarmStatesReset);
                  this.subscribe('import', (url) => {
                    if (url === 'no-changes') {
                      this.showInfo(this.i18n.gridMemberImportNoChanges);
                    } else if (url) {
                      const u = new URL(url);
                      if (u.host.toUpperCase() == window.location.host.toUpperCase()) {
                        url = u.hash;
                      }
                      const content = this.i18n.gridMemberImportSuccess.replace('{url}', url);
                      this.showInfo(content);
                    }
                  });
                  this.subscribe('detection-sync', (report) => {
                    const eng = this.correctCasing(report.engine);

                    switch (report.status) {
                      case 'success':
                        this.showInfo(this.i18n.syncSuccess.replace('{engine}', eng));
                        break;
                      case 'partial':
                        this.showWarning(this.i18n.syncPartialSuccess.replace('{engine}', eng));
                        break;
                      case 'error':
                        this.showError(this.i18n.syncFailure.replace('{engine}', eng));
                        break;
                      }
                  });

                  this.gridInfo[LOCAL_GRID_ID] = response.data;
                  await this.loadSubgridInfo();
                }
              } catch (error) {
                if (!background) {
                  // Only show the error on initial startup, otherwise the error
                  // will appear without the user having initiated it and will
                  // lead to confusion. There's already a connectivity indicator
                  // on the nav bar for the purpose of showing connection state.
                  this.showError(error);
                }
              }
            }
          }
        },
        async loadSubgridInfo() {
          if (!this.hasSubgrids()) return;
          var deferredError;
          for (var idx = 0; idx < this.subgrids.length; idx++) {
            const grid = this.subgrids[idx];
            try {
              const gridResponse = await this.papi.get('info', {params: { gridId: grid.id}});
              if (gridResponse) {
                this.gridInfo[grid.id] = gridResponse.data;
              }
              try {
                const alarmResponse = await this.papi.get('alarms/states', {params: { gridId: grid.id}});
                if (alarmResponse) {
                  const states = Array.isArray(alarmResponse.data) ? alarmResponse.data : (Array.isArray(alarmResponse) ? alarmResponse : []);
                  this.setSubgridAlarmStates(grid.id, states);
                }
              } catch (alarmError) {
                // Alarms may not be enabled or supported on this subgrid
              }
            } catch (error) {
              deferredError = error
            }
          }
          if (deferredError) {
            throw deferredError;
          }
        },
        getSelectedGridInfo() {
          const gridInfo = this.gridInfo[this.selectedGridId];
          return gridInfo;
        },
        getCustomReports() {
          return this.customReports || {};
        },
        checkUserSecuritySettings(infoResponse) {
          // Only force OTP on initial login, otherwise risk user losing data
          // on a case comment, etc. This only applies if the ForceUserOtp
          // setting was enabled after a user had already been logged in. Users
          // that login after that setting is enabled will repeatedly be taken
          // back to the settings until the user complies.
          if (this.securitySettingsAlreadyChecked) return;

          this.forceUserOtp = infoResponse.forceUserOtp;
          if (this.forceUserOtp) {
            // Check if already on settings screen
            if (location.hash.indexOf("/settings") == -1) {
              location.hash = "/settings?tab=security";

              // Do not set the securitySettingsAlreadyChecked here because we need it to continue
              // redirecting the user until they comply.
            }
          } else {
            // Do not attempt to force security settings for the remainder of this session.
            this.securitySettingsAlreadyChecked = true;
          }
        },
        getAuthFlowId() {
          return this.getSearchParam('flow');
        },
        getRedirectPage() {
          return this.getSearchParam('r');
        },
        getSearchParam(param) {
          const searchParams = new URLSearchParams(window.location.search);
          const value = searchParams.get(param);
          return value;
        },
        removeSearchParam(param) {
          const searchParams = new URLSearchParams(window.location.search);
          searchParams.delete(param);
          window.location.search = searchParams.toString();
        },
        loadParameters(section, callback) {
          if (this.parametersLoaded) {
            callback(this.parameters[section])
          } else {
            this.parameterSection = section;
            this.parameterCallback = callback;
          }
        },
        async logout() {
          try {
            const response = await this.$root.authApi.get('logout/browser');
            location.href = response.data.logout_url;
          } catch (error) {
            this.$root.showError(this.i18n.logoutFailure);
          }
        },
        toggleTheme() {
          this.theme.change(this.theme.global.current.dark ? 'light' : 'dark');
          this.timestamp = Date.now();
          this.updateEditorTheme();
        },
        setFavicon() {
          const colorSchemeString = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
            ? '-dark'
            : '';

          const svgFavicon = document.querySelector('.so-favicon[type="image/svg+xml"]'),
                pngFavicon = document.querySelector('.so-favicon[type="image/png"]');

          if (pngFavicon && svgFavicon) {
            const ext = ".svg";
            var iconIndex = svgFavicon.href.lastIndexOf("/");
            var tagIndex = svgFavicon.href.indexOf("-", iconIndex);
            const extIndex = svgFavicon.href.indexOf(ext, iconIndex);
            if (tagIndex > extIndex) tagIndex = -1;
            const baseText = svgFavicon.href.substring(0, tagIndex !== -1 ? tagIndex : extIndex);
            const queryParam = svgFavicon.href.substring(extIndex + ext.length);

            const attention = this.isAttentionNeeded() ? '-attention' : ''
            pngFavicon.href = `${baseText}${colorSchemeString}${attention}.png${queryParam}`;
            svgFavicon.href = `${baseText}${colorSchemeString}${attention}.svg${queryParam}`;
          }
        },
        setSubtitle(subtitle) {
          this.subtitle = subtitle;
          this.updateTitle();
        },
        updateTitle() {
          var title = "";
          title += this.isAttentionNeeded() ? "! " : "";
          title += "Security Onion";
          if (this.subtitle && this.subtitle.length > 0) {
            title += " - " + this.subtitle;
          }
          document.title = title;
        },
        drawAttention(elementId) {
          var element = $(elementId);
          if (element && element.removeClass) {
            element.removeClass('waggle');
            setTimeout(function() {
              element.addClass('waggle');
            }, 100);
          }
        },
        isLicenseUnprovisioned() {
          return this.licenseStatus == null || this.licenseStatus == LICENSE_STATUS_UNPROVISIONED;
        },
        isLicensed(feat) {
          return this.licenseKey != null && this.licenseStatus == LICENSE_STATUS_ACTIVE &&
              (!this.licenseKey.features.length || this.licenseKey.features.indexOf(feat) != -1);
        },
        colorLicenseStatus(value) {
          if (value == LICENSE_STATUS_ACTIVE) {
            if (this.licenseKey.name != SECURITYONION_PRO) {
              return "white";
            }
            return 'success';
          }
          if (value == LICENSE_STATUS_EXCEEDED) return "error";
          if (value == LICENSE_STATUS_EXPIRED) return "warning";
          if (value == LICENSE_STATUS_INVALID) return "error";
          if (value == LICENSE_STATUS_PENDING) return "warning";
          return "info";
        },
        makeHeader(label, value) {
          return { text: label, value: value };
        },
        formatValueWithDefault(value, defaultValue) {
          return (value === null || value === '' ? defaultValue : String(value));
        },
        formatDateTime(date) {
          return this.formatDate(date, this.i18n.dateTimeFormat, this.i18n.dateUnknown);
        },
        formatLocalTimestamp(date, tz) {
          var utcTime = moment.utc(date);
          var localTime = utcTime.tz(tz);
          return localTime.format(this.i18n.timestampFormat);
        },
        formatTimestamp(date) {
          return this.formatDate(date, this.i18n.timestampFormat, this.i18n.dateUnknown);
        },
        // Date ranges are sent to the server as wall-clock text plus a zone, so every
        // moment used to build or parse one must be in that zone, not the browser's.
        getDateRangeEnd(dateRange, zone) {
          const pieces = dateRange.split(" - ");
          if (pieces.length == 2) {
            return moment.tz(pieces[1], this.i18n.timePickerFormat, zone);
          }
          return moment.tz(zone);
        },
        getDateRangeStart(dateRange, zone, relativeTimeValue, relativeTimeUnitName) {
          const pieces = dateRange.split(" - ");
          if (pieces.length == 2) {
            return moment.tz(pieces[0], this.i18n.timePickerFormat, zone);
          }
          if (!relativeTimeUnitName) {
            this.showError(this.i18n.relativeTimeUnitInvalid);
            throw new Error(this.i18n.relativeTimeUnitInvalid);
          }
          return moment.tz(zone).subtract(relativeTimeValue, relativeTimeUnitName);
        },
        formatDate(date, format, dflt) {
          var formatted = dflt;
          if (date) {
            const dateObj = moment(String(date));
            if (dateObj.isAfter('1000-01-01')) {
              formatted = dateObj.format(format);
            }
          }
          return formatted;
        },
        formatUTCDate(date) {
          let formatted = '';
          if (date) {
            const dateObj = moment.utc(String(date));
            if (dateObj.isAfter('1000-01-01')) {
              formatted = dateObj.format(this.i18n.dateFormat);
            }
          }
          return formatted;
        },
        formatDuration(duration) {
          if (duration != null) {
            return moment.duration(duration,"s").humanize();
          }
        },
        formatLongDuration(durationMs) {
          const totalSeconds = durationMs / 1000;
          const minutes = totalSeconds / 60;
          const hours = minutes / 60;
          const days = hours / 24;
          if (days >= 1) {
            return `${days.toFixed(1)}${this.i18n.dDays}`;
          }
          if (hours >= 1) {
            return `${hours.toFixed(1)}${this.i18n.hHours}`;
          }
          return `${Math.round(minutes)}${this.i18n.mMinutes}`;
        },
        formatHours(hours) {
          return this.formatDecimal2(hours);
        },
        formatDecimal1(num) {
          return this.formatDecimalPlaces(num, 1);
        },
        formatDecimal2(num) {
          return this.formatDecimalPlaces(num, 2);
        },
        formatDecimalPlaces(num, places) {
          if (!num) {
            num = 0.0;
          }
          return num.toFixed(places);
        },
        formatCount(count) {
          return Number(count).toLocaleString();
        },
        formatCountMK(count) {
          let modifiedCount = count;
          let suffix = '';
          let countStr;
          if (Math.abs(count) >= 1000000) {
            modifiedCount /= 1000000;
            countStr = this.formatDecimal1(modifiedCount).toLocaleString();
            suffix = this.i18n.mMillion;
          } else if (Math.abs(count) >= 1000) {
            modifiedCount /= 1000;
            countStr = this.formatDecimal1(modifiedCount).toLocaleString();
            suffix = this.i18n.kThousand;
          } else {
            countStr = this.formatCount(modifiedCount);
          }
          return countStr + suffix;
        },
        formatStringArray(strArray) {
          if (strArray != null && strArray.length > 0) {
            return strArray.join(", ");
          }
          return "";
        },
        escapeHtml(str) {
          if (!str) return '';
          return String(str).replace(/[&<>"']/g, (char) => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#39;',
          }[char]));
        },
        unescapeHtml(str) {
          if (!str) return '';
          return String(str)
            .replace(/&lt;/g, '<')
            .replace(/&gt;/g, '>')
            .replace(/&quot;/g, '"')
            .replace(/&#39;/g, "'")
            .replace(/&amp;/g, '&');
        },
        stripHtml(str) {
          if (!str) return '';
          return String(str).replace(/<[^>]*>/g, '');
        },
        // authored: written by a person, not AI.
        formatMarkdown(str, handleMermaid=false, authored=false) {
          marked.setOptions({
            renderer: new marked.Renderer(),
            smartLists: true,
            breaks: true
          })
          if (!handleMermaid) {
            marked.use({
              tokenizer: {
                url(src) {
                  // Blank function disables bare url tokenization
                }
              }
            })
            var md = str;
            if (str) {
              md = marked.parse(str);
              md = this.sanitizeMarkdownHtml(md, authored);
              md = this.wrapScrollableTables(md);
            }
            return md;
          } else {
            marked.use({
              tokenizer: {
                url(src) {
                  // Blank function disables bare url tokenization
                }
              },
              renderer: {
                code: function (code) {
                  if (code.lang == 'mermaid') {
                    return `<pre class="mermaid">${code.text}</pre>`;
                  }
                  return `<pre>${code.text}</pre>`;
                }
              }
            });
            var md = str;
            if (str) {
              this.initializeMermaid();
              md = marked.parse(str);
              md = this.sanitizeMarkdownHtml(md, authored);
              md = this.wrapScrollableTables(md);
            }
            return md;
          }
        },
        wrapScrollableTables(html) {
          if (!html || html.indexOf('<table') == -1) return html;
          const template = document.createElement('template');
          template.innerHTML = html;
          template.content.querySelectorAll('table').forEach(table => {
            if (table.parentElement && table.parentElement.classList.contains('markdown-table-scroll')) return;
            const wrapper = document.createElement('div');
            wrapper.className = 'markdown-table-scroll';
            wrapper.setAttribute('tabindex', '0');
            wrapper.setAttribute('role', 'region');
            wrapper.setAttribute('aria-label', this.i18n.ariaScrollableTable);
            table.replaceWith(wrapper);
            wrapper.appendChild(table);
          });
          return template.innerHTML;
        },
        sanitizeMarkdownHtml(html, authored = false) {
          if (!html) return '';
          const allowImages = authored && !!this.parameters.allowExternalMarkdownImages;
          return this.blockExternalResources(DOMPurify.sanitize(html, MARKDOWN_PURIFY_CONFIG), allowImages);
        },
        blockExternalResources(html, allowImages = false) {
          if (!html || (html.indexOf('<img') == -1 && html.indexOf('<a') == -1)) return html;
          const template = document.createElement('template');
          template.innerHTML = html;
          const isExternal = (value) => {
            try {
              const url = new URL(value, location.href);
              return url.origin !== location.origin && !['data:', 'blob:'].includes(url.protocol);
            } catch (e) {
              return true;
            }
          };
          template.content.querySelectorAll('img').forEach(img => {
            const src = img.getAttribute('src');
            if (allowImages || !src || !isExternal(src)) return;
            const link = document.createElement('a');
            link.setAttribute('href', src);
            link.textContent = this.i18n.externalImageBlocked.replace('{url}', src);
            img.replaceWith(link);
          });
          template.content.querySelectorAll('a[href]').forEach(a => {
            if (!isExternal(a.getAttribute('href'))) return;
            a.setAttribute('rel', 'noopener noreferrer');
            a.setAttribute('target', '_blank');
          });
          return template.innerHTML;
        },
        initializeMermaid() {
          if (typeof mermaid !== 'undefined' && !this.mermaidInitialized) {
            mermaid.initialize({
              startOnLoad: false,
              theme: this.$vuetify && this.$vuetify.theme.current.dark ? 'dark' : 'default',
              securityLevel: 'strict',
              fontFamily: 'inherit'
            });
            this.mermaidInitialized = true;
          }
        },
        renderMermaid() {
          if (typeof mermaid !== 'undefined' && this.mermaidInitialized) {
            mermaid.run();
          }
        },
        performMermaidRegexes(text) {
          return text.replace(/```mermaid(?:(?!```)[\s\S])*```/g, (chart) => chart
            // removes double blank lines from mermaid charts
            .replace(/\n\s*\n/g, '\n')
            // converts non-separator colons to ratio characters in mermaid charts
            .replace(/(?<!\s):/g, '\u2236'));
        },
        // The Mermaid cleanup breaks some valid Mermaid, so authored text skips it.
        formatMarkdownMermaid(text, render = true, authored = false) {
          if (!text) return '';
          const md = this.formatMarkdown(authored ? text : this.performMermaidRegexes(text), true, authored);
          if (render) this.$nextTick(() => this.renderMermaid());
          return md;
        },
        colorSeverity(value) {
          const val = (value || '').toLowerCase();
          if (val == "low_false" || val == "low") return "yellow";
          if (val == "medium_false" || val == "medium") return "orange-darken-1";
          if (val == "high_false" || val == "high") return "red-lighten-1";
          if (val == "critical_false" || val == "critical") return "red-darken-4";
          if (val == "info_false" || val == "info") return "grey";
          return "icon";
        },
        colorizeChip(color) {
          if (typeof color === 'string') {
            color = color.split('+')[0];
          }

          if (!this.$vuetify.theme.current.dark) {
            // light mode
            switch (color) {
              case 'white':
                color = 'secondary';
                break;
              case 'red':
                color = 'error';
                break;
              case 'green':
                color = 'success';
                break;
            }
          }

          return color;
        },
        isNodeInSubgrid(node) {
          return node.gridId != null && node.gridId.trim().length > 0;
        },
        hasSubgrids() {
          if (!(this.userHasRole('superuser') || this.userHasRole('subgrid-superuser') || this.userHasRole('subgrid-auditor'))) {
            return false;
          }
          return this.subgrids != null && this.subgrids.length > 0;
        },
        getSelectedGrid() {
          return this.subgrids.find((grid) => { return grid.id == this.selectedGridId });
        },
        adjustSubgridColVisibility(headers, size = "d-sm-table-cell") {
          this.updateColumnClass(headers, this.i18n.gridId, this.hasSubgrids());
        },
        updateColumnClass(headers, title, visible, size = "d-sm-table-cell") {
          const column = headers.find(function(item) {
            return item.title == title
          });
          if (!column) return;
          if (!visible) {
            column.align = ' d-none';
          } else {
            column.align = ' d-none ' + size;
          }
        },
        generateDatePickerPreselects(zone) {
          const now = () => moment.tz(zone);
          var preselects = {};
          preselects[this.i18n.datePreselectToday] = [now().startOf('day'), now().endOf('day')];
          preselects[this.i18n.datePreselectYesterday] = [now().subtract(1, 'days').startOf('day'), now().subtract(1, 'days').endOf('day')];
          preselects[this.i18n.datePreselectThisWeek] = [now().startOf('week'), now().endOf('week')];
          preselects[this.i18n.datePreselectLastWeek] = [now().subtract(1, 'week').startOf('week'), now().subtract(1, 'week').endOf('week')];
          preselects[this.i18n.datePreselectThisMonth] = [now().startOf('month'), now().endOf('month')];
          preselects[this.i18n.datePreselectLastMonth] = [now().subtract(1, 'month').startOf('month'), now().subtract(1, 'month').endOf('month')];
          preselects[this.i18n.datePreselectPrevious3d] = [now().subtract(3, 'days').startOf('day'), now().subtract(1, 'days').endOf('day')];
          preselects[this.i18n.datePreselectPrevious4d] = [now().subtract(4, 'days').startOf('day'), now().subtract(1, 'days').endOf('day')];
          preselects[this.i18n.datePreselectPrevious7d] = [now().subtract(7, 'days').startOf('day'), now().subtract(1, 'days').endOf('day')];
          preselects[this.i18n.datePreselectPrevious30d] = [now().subtract(30, 'days').startOf('day'), now().subtract(1, 'days').endOf('day')];
          preselects[this.i18n.datePreselect3dToNow] = [now().subtract(3, 'days'), now()];
          preselects[this.i18n.datePreselect4dToNow] = [now().subtract(4, 'days'), now()];
          preselects[this.i18n.datePreselect7dToNow] = [now().subtract(7, 'days'), now()];
          preselects[this.i18n.datePreselect30dToNow] = [now().subtract(30, 'days'), now()];
          return preselects;
        },
        applyDateRangePickerA11y(picker) {
          const $c = picker.container;
          const $input = picker.element;
          const ns = '.soA11y';
          const tabbables = () => $c.find('.ranges li, select:enabled, button:enabled').filter(':visible');

          const labelSelects = () => {
            $c.find('.drp-calendar.left .hourselect').attr('aria-label', this.i18n.ariaPickerStartHour);
            $c.find('.drp-calendar.left .minuteselect').attr('aria-label', this.i18n.ariaPickerStartMinute);
            $c.find('.drp-calendar.left .secondselect').attr('aria-label', this.i18n.ariaPickerStartSecond);
            $c.find('.drp-calendar.left .ampmselect').attr('aria-label', this.i18n.ariaPickerStartAmPm);
            $c.find('.drp-calendar.right .hourselect').attr('aria-label', this.i18n.ariaPickerEndHour);
            $c.find('.drp-calendar.right .minuteselect').attr('aria-label', this.i18n.ariaPickerEndMinute);
            $c.find('.drp-calendar.right .secondselect').attr('aria-label', this.i18n.ariaPickerEndSecond);
            $c.find('.drp-calendar.right .ampmselect').attr('aria-label', this.i18n.ariaPickerEndAmPm);
          };

          // the library re-opens the picker whenever the input gains focus
          const focusInput = () => {
            $input.off('focus.daterangepicker');
            $input.trigger('focus');
            $input.on('focus.daterangepicker', $.proxy(picker.show, picker));
          };

          const focusAfterInput = () => {
            const all = $('a[href], button, input, select, textarea, [tabindex]')
              .not('[tabindex="-1"], :disabled').not($c.find('*')).filter(':visible').toArray();
            const next = all[all.indexOf($input[0]) + 1];
            if (next) next.focus(); else focusInput();
          };

          labelSelects();
          $c.find('.ranges ul').attr('role', 'none');
          $c.find('.ranges li').attr({ tabindex: '0', role: 'button' });

          // the library hides the picker on Tab; move into it instead
          $input.off('keydown.daterangepicker').on('keydown.daterangepicker', e => {
            if (e.key === 'Tab' && !e.shiftKey && picker.isShowing && tabbables().length) {
              e.preventDefault();
              tabbables().first().trigger('focus');
              return;
            }
            picker.keydown(e);
          });

          $c.off('keydown' + ns).on('keydown' + ns, e => {
            if (e.key === 'Escape') {
              e.preventDefault();
              picker.hide();
              focusInput();
            } else if ((e.key === 'Enter' || e.key === ' ') && $(e.target).is('.ranges li')) {
              e.preventDefault();
              $(e.target).trigger('click');
            } else if (e.key === 'Tab') {
              const $t = tabbables();
              if (e.shiftKey && e.target === $t[0]) {
                e.preventDefault();
                focusInput();
              } else if (!e.shiftKey && e.target === $t[$t.length - 1]) {
                e.preventDefault();
                picker.hide();
                focusAfterInput();
              }
            }
          });

          $c.off('click' + ns).on('click' + ns, '.ranges li, .drp-buttons button', () => {
            labelSelects();
            if (!picker.isShowing) focusInput();
          });

          // the library re-renders the time selects on change, dropping their focus and labels
          let lastSelect = null;
          $c.off('focusin' + ns).on('focusin' + ns, 'select', e => {
            lastSelect = {
              side: $(e.target).closest('.drp-calendar').hasClass('left') ? 'left' : 'right',
              cls: e.target.classList[0],
            };
          });
          $c.off('change' + ns).on('change' + ns, () => {
            labelSelects();
            if (lastSelect) $c.find(`.drp-calendar.${lastSelect.side} select.${lastSelect.cls}`).trigger('focus');
          });
        },
        localizeMessage(origMsg, vars = null) {
          if (!origMsg) return "";
          var msg = origMsg;
          if (msg.response && msg.response.data) {
            msg = msg.response.data;
            if (msg.error && msg.error.reason) {
              msg = msg.error.reason;
            }
          }

          // Remove encapsulating quotes
          if (msg.startsWith != undefined && msg.startsWith("\"") && msg.endsWith("\"")) {
            msg = msg.substring(1, msg.length - 1);
          }

          var localized = this.i18n[msg];
          if (!localized) {
            if (origMsg.message) {
              msg = origMsg.message;
            }

            if (msg.length > 200) {
              msg = msg.substring(0, 200) + "...";
            }

            localized = msg;
          }

          if (vars && typeof vars == 'object') {
            return localized.replace(/\{(\w+)\}/g, function(match, key) {
              return vars[key] !== undefined ? vars[key] : match;
            });
          }
  
          return localized;
        },
        tryLocalize(msg) {
          const localized = this.localizeMessage(msg);
          if (localized) {
            return localized;
          }

          return msg;
        },
        correctCasing(origMsg) {
          const msg = (origMsg+'').toLowerCase();
          var localized = this.i18n['cc_'+msg];
          if (!localized) {
            return origMsg;
          }

          return localized;
        },
        showError(msg) {
          if (msg.name == "CanceledError") {
            this.showTip(this.i18n.requestCanceled);
            return;
          }

          this.error = true;
          this.errorMessage = this.localizeMessage(msg);
          this.announce(this.errorMessage, 'error');

          if (this.debug && msg && msg.stack) {
            console.log(msg.stack);
          }
        },
        showWarning(msg, skipLocalization) {
          this.warning = true;
          if (skipLocalization) {
            this.warningMessage = msg;
          } else {
            this.warningMessage = this.localizeMessage(msg);
          }
          this.announce(this.warningMessage, 'warning');
        },
        showInfo(msg) {
          this.info = true;
          this.infoMessage = msg;
          this.announce(msg, 'info');
        },
        showTip(msg, timeout) {
          this.error = false;
          this.warning = false;
          this.info = false;

          this.tip = true;
          this.tipMessage = msg;
          this.announce(msg, 'tip');
          if (timeout) {
            this.currentTipTimeout = timeout;
          } else {
            this.currentTipTimeout = this.tipTimeout;
          }
        },
        announce(msg, banner) {
          // The banners mount already filled, which screen readers skip, so mirror them into live regions that are always present.
          const region = ANNOUNCEMENT_REGIONS[banner];
          const text = new DOMParser().parseFromString(String(msg || ''), 'text/html').body.textContent;
          // Clear, then refill after a real delay so a repeated message is still a change and gets read again.
          this.clearAnnouncement(region);
          this.announcedBanners[region] = banner;
          this.announceTimers[region] = setTimeout(() => {
            // Hidden again before the text lands (even in the same tick, which no watcher sees), so stay silent.
            if (!this[banner]) return;
            this.exposeAnnouncementsToModals();
            this[region] = text;
          }, ANNOUNCE_DELAY_MS);
        },
        clearAnnouncement(region) {
          clearTimeout(this.announceTimers[region]);
          this[region] = '';
        },
        clearClosedAnnouncements() {
          // Once the banner a region is reading closes, drop its text so browse mode doesn't find a stale message.
          // Clearing is silent; refilling with a still-open sibling's text would read it again.
          Object.entries(this.announcedBanners).forEach(([region, banner]) => {
            if (!this[banner]) this.clearAnnouncement(region);
          });
        },
        exposeAnnouncementsToModals() {
          // Some browsers hide live regions outside an open aria-modal element, so the topmost open one owns them; an id may have only one owner.
          const modals = [...document.querySelectorAll('[aria-modal="true"]')];
          const owner = modals.filter(modal => modal.closest('.v-overlay')?.classList.contains('v-overlay--active')).at(-1);
          modals.forEach(modal => {
            const owns = (modal.getAttribute('aria-owns') || '').split(' ').filter(id => id && !ANNOUNCEMENT_REGION_IDS.includes(id));
            if (modal === owner) owns.push(...ANNOUNCEMENT_REGION_IDS);
            if (owns.length) {
              modal.setAttribute('aria-owns', owns.join(' '));
            } else {
              modal.removeAttribute('aria-owns');
            }
          });
        },
        muteSnackbarLiveRegion(vnode) {
          // The announce() regions already read banners; Vuetify's own snackbar region would read them again, piece by piece.
          vnode.el?.querySelectorAll('.v-snackbar__content[aria-live]').forEach(el => el.setAttribute('aria-live', 'off'));
        },
        showDisclaimer(msg, title, closeButton, storageKey) {
          const saved = localStorage.getItem(storageKey);
          if (saved !== 'true') {
            this.disclaimer = true;
            this.disclaimerMessage = msg;
            this.disclaimerTitle = title;
            this.disclaimerClose = closeButton;
            this.disclaimerStorageKey = storageKey;
          }
        },
        acceptDisclaimer() {
          localStorage.setItem(this.disclaimerStorageKey, 'true');
          this.disclaimer = false;
        },
        closeDisclaimerOnNav() {
          if (this.disclaimer) this.disclaimer = false;
        },
        startLoading(cancelCallback = null) {
          this.loading = true;
          this.error = false;
          this.warning = false;
          this.info = false;
          this.loadingCancelCallback = cancelCallback;
        },
        stopLoading() {
          this.loading = false;
        },
        saveToolbar() {
          localStorage['settings.app.navbar'] = this.toolbar;
        },
        saveTheme() {
          localStorage['settings.app.dark'] = this.$vuetify.theme.current.dark;
        },
        saveLocalSettings() {
          this.saveTheme();
          this.saveToolbar();
        },
        loadLocalSettings() {
          if (localStorage['settings.app.dark'] != undefined) {
            this.theme.change(localStorage['settings.app.dark'] == 'true' ? 'dark' : 'light');
            this.updateEditorTheme();
          }
          if (localStorage['settings.app.navbar'] != undefined) {
            this.toolbar = localStorage['settings.app.navbar'] == "true";
          }
        },
        updateEditorTheme() {
          var link = $('link[href^="css/external/prism-custom-"]')[0];
          if (link) {
            if (this.$vuetify.theme.current.dark) {
              link.href = "css/external/prism-custom-dark-v1.30.0.css";
            } else {
              link.href = "css/external/prism-custom-light-v1.30.0.css";
            }
          }
        },
        updateAgenticParams(update) {
          if (!update || !this.parameters) return;
          this.parameters.assistant = update;
          this.lastAgenticParamsJson = JSON.stringify(update);
        },
        subscribe(kind, fn) {
          this.ensureConnected();
          var list = this.subscriptions[kind];
          if (list == undefined) {
            list = [];
            this.subscriptions[kind] = list;
          }
          if (list.indexOf(fn) == -1) {
            list.push(fn);
          }
        },
        unsubscribe(kind, fn) {
          var list = this.subscriptions[kind];
          if (list != undefined) {
            var idx = list.indexOf(fn);
            if (idx > -1) {
              list.splice(idx, 1);
            }
          }
        },
        publish(kind, obj) {
          var listeners = this.subscriptions[kind];
          if (listeners) {
            listeners.forEach(function(listener) {
              listener(obj);
            });
          }
        },
        ensureConnected() {
          if (this.socket == null) {
            this.connected = false;
            this.reconnecting = false;
            this.openWebsocket();
            window.setInterval(this.openWebsocket, this.wsConnectionTimeout);
          }
        },
        openWebsocket() {
          if (!this.socket || this.socket.readyState == WebSocket.CLOSED ) {
            const vm = this;
            this.connected = false;
            this.reconnecting = true;
            this.log("WebSocket connecting to " + this.wsUrl);
            this.socket = new WebSocket(this.wsUrl);
            this.socket.onopen = function(evt) {
              vm.log("WebSocket connected");
              vm.connected = true;
              vm.reconnecting = false;
              vm.loadServerSettingsTime = 0; // Force reload of server settings in case new SOC config changed
              vm.loadAlarmStates();
              vm.updateStatus();
            };
            this.socket.onclose = function(evt) {
              vm.log("WebSocket closed, will attempt to reconnect");
              vm.socket = null;
              vm.connected = false;
              vm.reconnecting = false;
              vm.updateStatus();
            };
            this.socket.onmessage = function(evt) {
              var msg = JSON.parse(evt.data);
              vm.publish(msg.Kind, msg.Object);
            };
            this.socket.onerror = function(evt) {
              vm.log("WebSocket failure: " + evt.data);
            };
          } else {
            this.connected = true;
            this.reconnecting = false;
            try {
              this.socket.send('{ "Kind": "Ping" }');
              this.updateStatus();
            } catch (e) {
              this.log("Failed to ping manager");
              try {
                this.socket.close();
              } catch (ce) {
              }
              this.socket = null;
            }
          }
        },
        showLogin() {
          location.href = this.authUrl + "login/browser";
        },
        checkForUnauthorized(response) {
          if (response) {
            const redirectCookie = this.getCookie('AUTH_REDIRECT');
            if ((response.headers && response.headers['content-type'] == "text/html") ||
                (response.status == 401 && response.request.responseURL && response.request.responseURL.indexOf('/api/') == -1) ||
                (response.request.responseURL && response.request.responseURL.indexOf("/login/banner.md") == -1 && redirectCookie != null && redirectCookie.length > 0)) {
              this.deleteCookie('AUTH_REDIRECT');
              this.showLogin();
              return null
            }
          }
          return response;
        },
        apiRequestCallback(request) {
          if (this.selectedGridId && (!request.params || !('gridId' in request.params))) {
            if (!request.params) {
              request.params = {};
            }
            request.params["gridId"] = this.selectedGridId;
          }
          if (request.params && 'gridId' in request.params && request.params.gridId == LOCAL_GRID_ID) {
            delete request.params.gridId;
          }
          return request;
        },
        apiRequestFailedCallback(error) {
          return error;
        },
        apiSuccessCallback(response) {
          return this.checkForUnauthorized(response);
        },
        apiFailureCallback(error) {
          if (error.response && error.response.status >= 502 && error.response.status <= 504) {
            reconnecting = true;
          } else { 
            this.checkForUnauthorized(error.response);
          }
          throw error;
        },
        createApi(baseUrl) {
          const ax = axios.create({
            baseURL: baseUrl,
            timeout: this.connectionTimeout,
          });
          ax.interceptors.request.use(this.apiRequestCallback, this.apiRequestFailedCallback);
          ax.interceptors.response.use(this.apiSuccessCallback, this.apiFailureCallback);
          return ax;
        },
        setupApi() {
          this.papi = this.createApi(this.apiUrl);
        },
        setupAuth() {
          this.authApi = axios.create({
            baseURL: this.authUrl,
            timeout: this.connectionTimeout,
            withCredentials: true,
          });
          this.settingsUrl = this.authUrl + 'settings/browser';
        },
        setCookie(name, value, ageSecs) {
          let maxAge = "";
          if (ageSecs) {
            maxAge = ";Max-Age=" + ageSecs;
          }
          document.cookie = name + "=" + value + maxAge + ";Path=/";
        },
        getCookie(name) {
          let cookies = document.cookie.split(';');
          for (let i = 0; i < cookies.length; i++) {
              let cookie = cookies[i].trim();
              let pair = cookie.split("=", 2);
              if (pair.length == 2 && pair[0] == name) {
                return pair[1];
              }
          }
          return null;
        },
        deleteCookie(name) {
          this.setCookie(name, "", -1);
        },
        registerChart(chartType, chartName) {
          const app = Vue.getCurrentInstance().appContext.app;
          app.component(chartName, {
            extends: chartType,
            props: {
              data: { type: Object },
              options: { type: Object }
            },
            data() {
              return {
                chartData: this.data,
                chartOptions: this.options,
              };
            },
            setup(props, context) {
              return chartType.setup(props, context);
            },
          });
        },
        initializeCharts() {
          if (this.chartsInitialized) return;
          this.registerChart(VueChartJs.Bar, 'bar-chart');
          this.registerChart(VueChartJs.Line, 'line-chart');
          this.registerChart(VueChartJs.Pie, 'pie-chart');

          // Sankey is a separate third-party lib, so use the VueChartJs helper to add the custom chart
          const Sankey = VueChartJs.createTypedChart('sankey', Chart.controllers['sankey']);
          this.registerChart(Sankey, 'sankey-chart');

          this.chartsInitialized = true;
        },
        registerEditor() {
          const app = Vue.getCurrentInstance().appContext.app;
          app.component('prism-editor', PrismEditor.PrismEditor);
          app.directive('aria-textarea', {
            mounted(el) { moveAriaToPrismTextarea(el); },
            updated(el) { moveAriaToPrismTextarea(el); },
          });
        },
        initializeEditor() {
          if (this.editorInitialized) return;
          this.registerEditor();

          this.editorInitialized = true;
        },
        getColor(colorName, percent = 0) {
          percent = this.$root.$vuetify && this.$root.$vuetify.theme.current.dark ? percent * -1 : percent;
          var color = colorName;
          if (this.$root.$vuetify && this.$root.$vuetify.theme.current.colors[colorName]) {
            color = this.$root.$vuetify.theme.current.colors[colorName];
          }
          var R = parseInt(color.substring(1,3),16);
          var G = parseInt(color.substring(3,5),16);
          var B = parseInt(color.substring(5,7),16);

          R = parseInt(R * (100 + percent) / 100);
          G = parseInt(G * (100 + percent) / 100);
          B = parseInt(B * (100 + percent) / 100);

          R = (R<255)?R:255;
          G = (G<255)?G:255;
          B = (B<255)?B:255;

          var RR = ((R.toString(16).length==1)?"0"+R.toString(16):R.toString(16));
          var GG = ((G.toString(16).length==1)?"0"+G.toString(16):G.toString(16));
          var BB = ((B.toString(16).length==1)?"0"+B.toString(16):B.toString(16));

          return "#"+RR+GG+BB;
        },
        truncate(value, max) {
          const ellipses = "...";
          if (value.length > max + ellipses.length) {
            const half = max / 2;
            value = value.substring(0, half - 1) + ellipses + value.substring(value.length - half);
          }
          return value;
        },
        getAllGrids() {
          const grids = [{id: LOCAL_GRID_ID, name: this.i18n.gridLocal}];
          if (!this.hasSubgrids()) {
            return grids;
          }
          this.subgrids.forEach((grid) => {
            grid.name = grid.id;
            grids.push(grid);
          });
          return grids;
        },
        getAvatar(user) {
          if (user && user.length > 0) {
            return user.charAt(0).toLocaleUpperCase();
          }
          return this.i18n.na;
        },
        async getActiveUsers() {
          const users = await this.getUsers();
          return users.filter(user => user.status != 'locked');
        },
        async getAllUsers() {
          const allUsers = [];
          const allGrids = this.getAllGrids();
          for (idx in allGrids) {
            const grid = allGrids[idx];
            try {
              const response = await this.papi.get('users/', { params: { gridId: grid.id }});
              allUsers.push(...response.data);
            } catch (error) {
              this.showError(error);
            }
          }
          if (allUsers) {
            this.users = allUsers;
          }
          return this.users;
        },
        async getUsers() {
          // Returns selected subgrid's users
          try {
            const response = await this.papi.get('users/');
            return response.data;
          } catch (error) {
            this.showError(error);
          }
          return [];
        },
        // Pseudo-users resolvable by id but intentionally absent from users/ enumeration
        getSpecialUser(id) {
          switch (id) {
            case SYSTEM_USER_ID:
              return { id: id, email: this.i18n.systemUser };
            case AGENT_USER_ID:
            case 'agent':
              return { id: id, email: this.i18n.agentUser };
          }
          return null;
        },
        async getUserById(id) {
          const special = this.getSpecialUser(id);
          if (special) {
            return special;
          }
          const nowTime = new Date().time;
          if (this.users.length == 0 || (nowTime - this.usersLoadedTime > this.cacheRefreshIntervalMs)) {
            await this.getAllUsers();
            this.usersLoadedTime = nowTime;
          }
          return this.getUserByIdViaCache(id);
        },
        getUserByIdViaCache(id) {
          const special = this.getSpecialUser(id);
          if (special) {
            return special;
          }
          if (this.users) {
            for (var idx = 0; idx < this.users.length; idx++) {
              const user = this.users[idx];
              if (user.id == id) {
                return user;
              }
            }
          }
          return null;
        },
        getUserDisplayName(user) {
          if (!user) {
            return "";
          }
          return user.email;
        },
        async populateUserDetails(obj, idField, outputField) {
          if (obj[idField] && obj[idField].length > 0) {
            const id = obj[idField];
            const user = await this.$root.getUserById(id);
            if (user) {
              const displayName = this.getUserDisplayName(user);
              if (Vue.isRef(obj[outputField])) {
                obj[outputField].value = displayName;
              } else {
                obj[outputField] = displayName;
              }
            } else {
              obj[outputField] = id;
            }
          }
        },
        isClientAdmin(user = null) {
          return this.isUserAdmin(user);
        },
        isUserAdmin(user = null) {
          return this.userHasRole("superuser", user);
        },
        // Mirrors the built-in rbac/roles grants for Onion AI; the server still enforces them.
        canReadOnionAi(user = null) {
          return ["analyst", "auditor", "superuser"].some(role => this.userHasRole(role, user));
        },
        canWriteOnionAi(user = null) {
          return ["analyst", "superuser"].some(role => this.userHasRole(role, user));
        },
        canReadAutomations(user = null) {
          return this.canReadOnionAi(user);
        },
        canStartInvestigations(user = null) {
          return this.canWriteOnionAi(user);
        },
        canReadInvestigations(user = null) {
          return this.canReadOnionAi(user);
        },
        isMyUser(user) {
          return user != null && this.user != null && user.id == this.user.id;
        },
        userHasRole(role, user = null) {
          if (!user) {
            user = this.user;
          }

          if (!user) return false;

          return user.roles.indexOf(role) != -1;
        },
        userHasPerm(permission) {
          return this.permissions.includes(permission);
        },
        updateStatus(status) {
          if (status) {
            this.statusByGridId[status.gridId] = status;
          }
          this.setFavicon();
          this.updateTitle();
          this.loadServerSettings(true);
        },
        setSubgridAlarmStates(gridId, states) {
          if (!this.alarmStates) this.alarmStates = [];
          const targetGridId = gridId || LOCAL_GRID_ID;
          const otherStates = this.alarmStates.filter(s => (s.gridId || LOCAL_GRID_ID) !== targetGridId);
          const newStates = (states || []).map(s => ({ ...s, gridId: targetGridId }));
          this.alarmStates = [...otherStates, ...newStates];
          this.updateStatus();
        },
        onAlarmStateUpdate(state) {
          if (!state || !state.alarmId) return;
          if (!this.alarmStates) this.alarmStates = [];
          const gridId = state.gridId || LOCAL_GRID_ID;
          const idx = this.alarmStates.findIndex(s => s.alarmId === state.alarmId && s.nodeId === state.nodeId && (s.gridId || LOCAL_GRID_ID) === gridId);
          const stateWithGrid = { ...state, gridId };
          if (idx !== -1) {
            this.alarmStates.splice(idx, 1, stateWithGrid);
          } else {
            this.alarmStates.push(stateWithGrid);
          }
          this.updateStatus();
          this.setFavicon();
          this.updateTitle();
        },
        onAlarmDelete(payload) {
          const alarmId = typeof payload === 'string' ? payload : payload?.alarmId;
          this.removeAlarmStates(alarmId, payload?.gridId);
        },
        onAlarmStatesReset(payload) {
          this.removeAlarmStates(payload?.alarmId, payload?.gridId);
        },
        removeAlarmStates(alarmId, gridId) {
          if (!alarmId) return;
          if (this.alarmStates && this.alarmStates.length > 0) {
            const initialLen = this.alarmStates.length;
            this.alarmStates = this.alarmStates.filter(s => {
              if (s.alarmId !== alarmId) return true;
              if (gridId !== undefined && gridId !== null && (s.gridId || LOCAL_GRID_ID) !== (gridId || LOCAL_GRID_ID)) return true;
              return false;
            });
            if (this.alarmStates.length !== initialLen) {
              this.updateStatus();
              this.setFavicon();
              this.updateTitle();
            }
          }
        },
        loadAlarmStates() {
          if (!this.username) return Promise.resolve();
          return this.papi.get('alarms/states', { params: { gridId: LOCAL_GRID_ID } })
            .then(response => {
              const localStates = (response?.data || []).map(s => ({ ...s, gridId: LOCAL_GRID_ID }));
              const subgridStates = (this.alarmStates || []).filter(s => s.gridId && s.gridId !== LOCAL_GRID_ID);
              this.alarmStates = [...localStates, ...subgridStates];
              this.alarmStatesLoaded = true;
              this.updateStatus();
              this.setFavicon();
              this.updateTitle();
            })
            .catch(() => {});
        },
        isAlarmActive(gridId) {
          if (!this.alarmStates || this.alarmStates.length === 0) return false;
          const targetGridId = gridId !== undefined && gridId !== null ? gridId : LOCAL_GRID_ID;
          return this.alarmStates.some(s => (s.gridId || LOCAL_GRID_ID) === targetGridId && s.status === 'alarm');
        },
        getDetectionEngines() {
          return ['elastalert', 'strelka', 'suricata'];
        },
        getDetectionEngineStatusClass(engine) {
          switch (this.getDetectionEngineStatus(engine)) {
            case "MigrationFailure": return "text-warning";
            case "SyncFailure": return "text-warning";
            case "IntegrityFailure": return "text-warning";
            case "Blocked": return "text-warning";
            case "Healthy": return "text-success";
          }
          return "text-normal";
        },
        getDetectionEngineStatus(engine) {
          const status = this.getCurrentStatus();
          if (!status || !status.detections || !status.detections[engine]) {
            return "Unknown";
          }

          const engineStatus = this.statusByGridId[this.selectedGridId].detections[engine];

          // Order is important in this if/else block. Certain status should take priority. For example,
          // If a sync failure and integrity failure both occurred then show the integrity failure, because
          // if it got to the integrity check then the sync finished but the integrity check failed.
          if (engineStatus.blocked) {
            return "Blocked";
          } else if (engineStatus.migrating) {
            return "Migrating";
          } else if (engineStatus.importing && engineStatus.syncing) {
            return "Importing";
          } else if (engineStatus.migrationFailure) {
            return "MigrationFailure";
          } else if (engineStatus.integrityFailure) {
            return "IntegrityFailure";
          } else if (engineStatus.syncFailure) {
            return "SyncFailure";
          } else if (engineStatus.importing && !engineStatus.syncing) {
            return "ImportPending";
          } else if (engineStatus.syncing) {
            return "Syncing";
          }
          return "Healthy";
        },
        isDetectionEngineStatusUnhealthy(engine) {
          switch (this.getDetectionEngineStatus(engine)) {
            case "Migrating":
            case "Importing":
            case "ImportPending":
            case "Pending":
            case "Syncing":
            case "Healthy":
            case "Unknown":
              return false;
          }
          return true;
        },
        getCurrentStatus() {
          return this.statusByGridId[this.selectedGridId];
        },
        getSubgridIcon(gridId) {
          if (this.isGridAttentionNeeded(gridId)) {
            return 'fa-exclamation';
          } else if (this.isGridDetectionsUpdating(gridId)) {
            return 'fa-hourglass-half';
          }
          return '';
        },
        getSubgridColor(gridId) {
          if (this.isGridAttentionNeeded(gridId)) {
            return 'warning';
          }
          return '';
        },
        isGridDetectionsUnhealthy(gridId) {
          const status = this.statusByGridId[gridId];
          if (status != null && status.detections != null &&
            ( status.detections.elastalert.integrityFailure ||
              status.detections.suricata.integrityFailure ||
              status.detections.strelka.integrityFailure ||
              status.detections.elastalert.syncFailure ||
              status.detections.suricata.syncFailure ||
              status.detections.strelka.syncFailure ||
              status.detections.elastalert.migrationFailure ||
              status.detections.suricata.migrationFailure ||
              status.detections.strelka.migrationFailure )) {
            return true;
          }
          return false;
        },
        isDetectionsUnhealthy() {
          for (gridId in this.statusByGridId) {
            if (this.isGridDetectionsUnhealthy(gridId)) {
              return true;
            }
          }
          return false;
        },
        isGridDetectionsUpdating(gridId) {
          const status = this.statusByGridId[gridId];
          return status != null && status.detections != null &&
            !this.isGridDetectionsUnhealthy(gridId) &&
            ( status.detections.elastalert.importing === true ||
              status.detections.elastalert.migrating === true ||
              status.detections.elastalert.syncing === true ||
              status.detections.strelka.importing === true ||
              status.detections.strelka.migrating === true ||
              status.detections.strelka.syncing === true ||
              status.detections.suricata.importing === true ||
              status.detections.suricata.migrating === true ||
              status.detections.suricata.syncing === true );
        },
        isDetectionsUpdating() {
          for (gridId in this.statusByGridId) {
            if (this.isGridDetectionsUpdating(gridId)) {
              return true;
            }
          }
          return false;
        },
        isGridUnhealthy(gridId) {
          const status = this.statusByGridId[gridId];
          if (status && status.grid && status.grid.unhealthyNodeCount > 0) {
            return true;
          }
          if (this.isAlarmActive(gridId)) {
            return true;
          }
          return false;
        },
        isAssistantUnhealthy() {
          return this.assistantStatus === ASSISTANT_STATUS_FAULT;
        },
        showAssistantFault() {
          if (this.isAssistantUnhealthy()) {
            this.showError(this.i18n.assistantStatusFault);
          }
        },
        isUnhealthy() {
          for (gridId in this.statusByGridId) {
            if (this.isGridUnhealthy(gridId)) {
              return true;
            }
          }
          return false;
        },
        isNewGridAlert(gridId) {
          const status = this.statusByGridId[gridId];
          if (status && status.alerts && status.alerts.newCount  > 0) {
            return true;
          }
          return false;
        },
        isNewAlert() {
          for (gridId in this.statusByGridId) {
            if (this.isNewGridAlert(gridId)) {
              return true;
            }
          }
          return false;
        },
        isGridAttentionNeeded(gridId) {
          return this.isNewGridAlert(gridId) || this.isGridUnhealthy(gridId) || this.isGridDetectionsUnhealthy(gridId);
        },
        isAttentionNeeded() {
          return this.isNewAlert() || this.isUnhealthy() || this.isDetectionsUnhealthy() || this.isAssistantUnhealthy() || !this.connected || this.reconnecting;
        },
        isMaximized() {
          return this.maximizedTarget != null;
        },
        maximizeById(targetId, escapeFn=null) {
          const target = document.getElementById(targetId);
          if (target) {
            return this.maximize(target, escapeFn);
          }
          return false;
        },
        maximize(target, escapeFn=null) {
          this.unmaximize();
          this.maximizedTarget = target;
          this.maximizedOrigWidth = target.style.width;
          this.maximizedOrigHeight = target.style.height;
          target.classList.add("maximized");
          document.documentElement.classList.add("maximized-bg");
          window.scrollTo(0,0);
          this.maximizedCancelFn = escapeFn;
          document.addEventListener('keydown', this.unmaximizeEscapeListener);
          return true;
        },
        unmaximize(userInitiated=false) {
          if (!this.maximizedTarget) return;
          if (userInitiated && this.maximizedCancelFn) {
            if (this.maximizedCancelFn(this.maximizeTarget)) return;
          }
          this.maximizedTarget.classList.remove("maximized");
          document.documentElement.classList.remove("maximized-bg");
          this.maximizedTarget.style.width = this.maximizedOrigWidth;
          this.maximizedTarget.style.height = this.maximizedOrigHeight;
          this.maximizedTarget = null;
          this.maximizedCancelFn = null;
          document.removeEventListener('keydown', this.unmaximizeEscapeListener);
        },
        unmaximizeEscapeListener(event) {
          if (event.code == "Escape") {
            this.unmaximize(true);
          }
          if (typeof event.cancelable !== "boolean" || event.cancelable) {
            event.preventDefault();
          }
        },
        batchLookup(ips, comp) {
          ips = ips.filter(ip => (this.isIPv4(ip) || this.isIPv6(ip)) && !this.ip2host[ip]);
          if (ips.length) {
            ips = [...new Set(ips)];
            ips.forEach(ip => this.ip2host[ip] = []);

            // Do not use subgrid ID for this API call.
            this.papi.put('util/reverse-lookup', ips, {params: { gridId: LOCAL_GRID_ID}}).then(response => {
              for (let entry in response.data) {
                let existing = this.ip2host[entry];
                if (!existing) {
                  existing = [];
                }

                if (response.data && response.data[entry] && response.data[entry].length) {
                  let arr = this.ip2host[entry];
                  if (!arr || !arr.length) {
                    arr = [];
                  }

                  arr.push(...response.data[entry]);
                  this.ip2host[entry] = arr;
                }
              }
              comp.$forceUpdate();
            });
          }
        },
        isIPv4(str) {
          if (typeof str === 'string') {
            return !!str.match(/^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/);
          }

          return false;
        },
        isIPv6(str) {
          if (typeof str === 'string') {
            return !!str.match(/^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/i);
          }

          return false;
        },
        isTrue(b) {
          return b === true || ("" + b).toLowerCase() == "true";
        },
        tryResolveAlias(field, value) {
          var alias = this.pickHostname(value);
          if (alias) {
            return alias;
          }

          if (field && field.endsWith('detection.author')) {
            return this.tryLocalize(value);
          }

          alias = this.pickUserInfo(field, value);
          if (alias) {
            return alias;
          }

          return null;
        },
        pickUserInfo(field, value) {
          if (field && field.endsWith('_by')) {
            // try to resolve the username
            const user = this.getUserByIdViaCache(value);
            if (user) {
              return this.getUserDisplayName(user);
            }
          }
          return null;
        },
        pickHostname(ip) {
          const arr = this.ip2host[ip];
          if (arr && arr.length) {
            const names = this.ip2host[ip].filter(host => host != ip);
            if (names.length) {
              return names[0];
            }
          }

          return '';
        },
        dateAwareCompare(field) {
          return (a, b) => {
            return new Date(a[field]) - new Date(b[field]);
          }
        },
        getZone() {
          return localStorage['timezone'] || moment.tz.guess();
        },
        setZone(zone) {
          localStorage['timezone'] = zone;
        },
        // Route query pieces for a link into Hunt: the range text plus the zone it is written in.
        getDateRangeQuery(start, end, zone) {
          const fmt = this.i18n.timePickerFormat;
          return { t: moment(start).tz(zone).format(fmt) + ' - ' + moment(end).tz(zone).format(fmt), z: zone };
        },
        getLastHourRangeQuery(zone) {
          return this.getDateRangeQuery(moment().subtract(1, 'hours'), moment(), zone);
        },
        dateToRangeQuery(d, zone) {
          return this.getDateRangeQuery(moment(d).subtract(1, 'second'), moment(d).add(1, 'second'), zone);
        },
        async export(params, beginDate, endDate) {
          this.startLoading();
          try {
            const response = await this.papi.post('job/', {
              kind: 'reports',
              nodeId: this.exportNodeId,
              filter: {
                beginTime: beginDate,
                endTime: endDate,
                parameters: params
              }
            });
            if (response && response.data) {
              this.showTip(this.i18n.exportJobEnqueued.replace('{jobId}', response.data.id));
            }
          } catch (error) {
            this.showError(error);
          }
          this.stopLoading();
        },
        verifyRuleSyntax(det) {
          const rules = this.ruleValidators[det.language.toLowerCase()];
          let content = det.content;
          if (det.language.toLowerCase() === 'yara') {
            content = this.yaraContentForSyntaxCheck(content);
          }
          for (let i = 0; i < rules.length; i++) {
            if (rules[i].pattern.test(content) === rules[i].match) {
              return rules[i].message;
            }
          }

          return null;
        },
        // Drop the preamble the Strelka parser already accepts so a duplicated
        // community rule can be saved. securityonion-yara rules often start with
        // imports, comments, or whitespace rather than "rule". Do not skip
        // "global" or "include"; ValidateRule rejects those.
        yaraContentForSyntaxCheck(content) {
          if (!content) {
            return '';
          }

          // Whitespace, // and /* */ comments, and import "x" lines. An import may
          // be followed by a comment on the same line, as the parser allows. \r is
          // included because the parser skips CR before it checks the import line.
          // Single quotes are not skipped: YARA requires double quotes. The parser
          // would still treat "import 'pe'" as an import, but that form is invalid
          // YARA and is not used by securityonion-yara.
          const preamble = /^(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?(?:\*\/|$)|import[ \t]+"[^"\n]*"(?=[ \t]*(?:\/[/*]|\r?\n|$)))*/;
          // The parser strips only a lowercase "private " prefix, then matches rule case-insensitively.
          const privatePrefix = /^private \s*(?=[Rr][Uu][Ll][Ee]\b)/;

          return String(content).replace(preamble, '').replace(privatePrefix, '');
        },
        parseMultiDocYaml(content) {
          // FAILSAFE loads an empty document as '' rather than null
          return jsyaml.loadAll(content, { schema: jsyaml.FAILSAFE_SCHEMA }).filter((doc) => doc !== null && doc !== '');
        },
      },
      created() {
        this.log("Initializing application components");
        if (this.redirectIfAuthCompleted()) return;
        if (this.redirectRoute()) return;
        this.setupApi();
        this.setupAuth();
        this.log("Initialization complete");
      },
      mounted() {
        this.setFavicon();

        const universalFuncs = {
          formatUTCDate: this.formatUTCDate,
          formatDateTime: this.formatDateTime,
          formatDuration: this.formatDuration,
          formatHours: this.formatHours,
          formatDecimal1: this.formatDecimal1,
          formatDecimal2: this.formatDecimal2,
          formatCount: this.formatCount,
          formatMarkdown: this.formatMarkdown,
          formatTimestamp: this.formatTimestamp,
          colorSeverity: this.colorSeverity,
          colorizeChip: this.colorizeChip,
        };

        // Register these functions globally
        Object.keys(universalFuncs).forEach(key => {
          app.config.globalProperties[key] = universalFuncs[key];
        });

        window.matchMedia('(prefers-color-scheme: dark)').addListener(() => this.setFavicon());
        this.loadServerSettings(false);
        this.loadLocalSettings();
        $('#app')[0].style.display = "block";

        router.isReady().then(() => {
          this.onLocationUpdated(this.$route, null);
        });
      },
    };

    const app = Vue.createApp(comp);
    app.use(vuetify);
    app.use(router);

    for (let i = 0; i < components.length; i++) {
      app.component(components[i].name, components[i].component);
    }

    for (let i = 0; i < directives.length; i++) {
      app.directive(directives[i].name, directives[i].directive);
    }

    app.mount('#app');
  });
});

const cacheBuster = document.currentScript ? new URL(document.currentScript.src).search : '';
function loadPageTemplate(templateId, templatePath) {
  const promise = new Promise((resolve, reject) => {
    const page = $("<template>", {id: templateId});
    page.load(templatePath + cacheBuster, function(response, status) {
      if (status === "success") {
        $('body').append(page);
        resolve();
      } else {
        reject(new Error(`Failed to load template: ${templatePath}`));
      }
    });
  });

  templatePromises.push(promise);
  return promise;
}
