// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('../test_common.js');
require('./home.js');

let comp;

beforeEach(() => {
  comp = getComponent("home");
  resetPapi();
});

test('loadChanges', async () => {
  const showErrorMock = mockShowError();
  const data = 'MOTD';

  const _createApi = comp.$root.createApi;
  const mock = jest.fn().mockReturnValue({
    get: () => { return { data: data } },
  });

  comp.$root.createApi = mock;

  // test
  await comp.loadChanges();

  // verify
  expect(showErrorMock).toHaveBeenCalledTimes(0);
  expect(mock).toHaveBeenCalledTimes(1);
  expect(comp.motd).toBe(data);

  comp.$root.createApi = _createApi;
});

test('loadChanges error', async () => {
  const showErrorMock = mockShowError();
  const _createApi = comp.$root.createApi;
  const mock = jest.fn().mockReturnValue({
    get: () => { throw new Error() },
  });

  comp.$root.createApi = mock;

  // test
  await comp.loadChanges();

  // verify
  expect(mock).toHaveBeenCalledTimes(1);
  expect(showErrorMock).toHaveBeenCalledTimes(1);
  expect(comp.motd).toBe('');

  comp.$root.createApi = _createApi;
});

const HIDDEN_KEY = 'settings.home.checklistHiddenVersion';
const NEWS_HIDDEN_KEY = 'settings.home.newsHiddenVersion';
const TRIAGE_ID = 'triage-id';
const ALL_PERMS = ['config/read', 'config/write', 'assistant/read', 'automations/read'];

describe('checklist and news', () => {
  const rootKeys = ['createApi', 'startLoading', 'stopLoading', 'isLicensed', 'permissions', 'parameters', 'parametersLoaded',
    'user', 'detectionsEnabled', 'statusByGridId', 'alarmStates', 'version', 'loadParameters'];
  let saved;
  let showErrorMock;

  function engines(overrides = {}) {
    return { elastalert: {}, suricata: {}, strelka: {}, ...overrides };
  }

  function states() {
    return Object.fromEntries(comp.getChecklistItems().map(item => [item.id, item.state]));
  }

  function item(id) {
    return comp.getChecklistItems().find(i => i.id === id);
  }

  function withStates(...list) {
    return list.map(state => ({ state }));
  }

  // Every item is done; each test breaks what it needs.
  beforeEach(() => {
    const root = comp.$root;
    saved = Object.fromEntries(rootKeys.map(key => [key, root[key]]));
    showErrorMock = mockShowError();
    root.startLoading = jest.fn();
    root.stopLoading = jest.fn();
    root.isLicensed = jest.fn(feat => feat === 'oai');
    root.permissions = [...ALL_PERMS];
    root.parameters = { assistant: { enabled: true, agentic: true, alertTriageAutomationId: TRIAGE_ID } };
    root.user = { totpStatus: 'enabled' };
    root.detectionsEnabled = true;
    root.statusByGridId = { '': { grid: { unhealthyNodeCount: 0 }, detections: engines() } };
    root.alarmStates = [];
    root.version = '4.0.0';
    comp.alertTriageEnabled = true;
    comp.$refs = {};
    delete localStorage[HIDDEN_KEY];
  });

  afterEach(() => {
    Object.assign(comp.$root, saved);
    delete localStorage[HIDDEN_KEY];
    delete localStorage[NEWS_HIDDEN_KEY];
  });

  test('created reads the hidden version and waits for the parameters', () => {
    localStorage[HIDDEN_KEY] = '4.0.0';
    localStorage[NEWS_HIDDEN_KEY] = '3.5.0';
    comp.loadChanges = jest.fn();
    comp.loadWhatsNew = jest.fn();
    comp.loadAlertTriage = jest.fn();
    comp.$root.parametersLoaded = false;

    comp.created();

    expect(comp.hiddenVersion).toBe('4.0.0');
    expect(comp.hiddenNewsVersion).toBe('3.5.0');
    expect(comp.loadChanges).toHaveBeenCalledTimes(1);
    expect(comp.loadWhatsNew).toHaveBeenCalledTimes(1);
    expect(comp.loadAlertTriage).not.toHaveBeenCalled();
    expect(comp.$root.parameterCallback).toBe(comp.loadAlertTriage);
    comp.$root.parameterCallback = null;
  });

  test.each([
    ['content', '### News\n', '### News'],
    ['whitespace', ' \n\t', ''],
    ['empty', '', ''],
  ])('loadWhatsNew %s', async (_, data, expected) => {
    const get = jest.fn().mockResolvedValue({ data });
    comp.$root.createApi = () => ({ get });

    await comp.loadWhatsNew();

    expect(get.mock.calls[0][0]).toMatch(/^whatsnew\.md\?v=\d+$/);
    expect(comp.whatsNew).toBe(expected);
    expect(showErrorMock).not.toHaveBeenCalled();
    expect(comp.$root.stopLoading).toHaveBeenCalledTimes(1);
  });

  test('loadWhatsNew error', async () => {
    comp.$root.createApi = () => ({ get: jest.fn().mockRejectedValue(new Error('missing')) });

    await comp.loadWhatsNew();

    expect(comp.whatsNew).toBe('');
    expect(showErrorMock).toHaveBeenCalledTimes(1);
    expect(comp.$root.stopLoading).toHaveBeenCalledTimes(1);
  });

  test.each([true, false])('loadAlertTriage enabled %s', async (enabled) => {
    comp.alertTriageEnabled = null;
    const get = mockPapi('get', { data: { enabled } });

    await comp.loadAlertTriage(comp.$root.parameters.assistant);

    expect(get).toHaveBeenCalledWith('assistant/automations/' + TRIAGE_ID);
    expect(item('alerttriage').state).toBe(enabled ? 'done' : 'open');
    expect(comp.$root.stopLoading).toHaveBeenCalledTimes(1);
  });

  test('loadAlertTriage error', async () => {
    comp.alertTriageEnabled = null;
    mockPapi('get', null, new Error('failed'));

    await comp.loadAlertTriage(comp.$root.parameters.assistant);

    expect(item('alerttriage').state).toBe('unknown');
    expect(showErrorMock).toHaveBeenCalledTimes(1);
    expect(comp.$root.stopLoading).toHaveBeenCalledTimes(1);
  });

  test.each([
    ['license', () => { comp.$root.isLicensed = () => false; }],
    ['Onion AI', () => { comp.$root.parameters.assistant.enabled = false; }],
    ['agentic mode', () => { comp.$root.parameters.assistant.agentic = false; }],
    ['automations/read', () => { comp.$root.permissions = ['config/read']; }],
    ['parameters', () => { comp.$root.parameters.assistant = undefined; }],
  ])('loadAlertTriage sends nothing without %s', async (_, remove) => {
    const get = mockPapi('get', { data: { enabled: true } });
    remove();

    await comp.loadAlertTriage(comp.$root.parameters.assistant);

    expect(get).not.toHaveBeenCalled();
    expect(comp.$root.startLoading).not.toHaveBeenCalled();
  });

  test('areCardsReady waits for the parameters, the news and alert triage', async () => {
    comp.$root.parametersLoaded = true;
    expect(comp.areCardsReady()).toBe(false);

    comp.$root.createApi = () => ({ get: jest.fn().mockRejectedValue(new Error('missing')) });
    await comp.loadWhatsNew();
    expect(comp.areCardsReady()).toBe(false);

    mockPapi('get', null, new Error('failed'));
    await comp.loadAlertTriage(comp.$root.parameters.assistant);
    expect(comp.areCardsReady()).toBe(true);

    comp.$root.parametersLoaded = false;
    expect(comp.areCardsReady()).toBe(false);
  });

  test('areCardsReady when alert triage has nothing to read', async () => {
    comp.$root.parametersLoaded = true;
    comp.whatsNewLoaded = true;
    comp.$root.isLicensed = () => false;
    await comp.loadAlertTriage(comp.$root.parameters.assistant);
    expect(comp.areCardsReady()).toBe(true);
  });

  test('a later visit starts from the last card data', () => {
    const first = comp.data();
    const last = { whatsNew: '### News', whatsNewLoaded: true, alertTriageEnabled: false, alertTriageFailed: true, alertTriageLoaded: true };
    Object.assign(comp, last);

    comp.beforeUnmount();
    expect(comp.data()).toMatchObject({ ...last, showFullChecklist: false });

    Object.assign(comp, first);
    comp.beforeUnmount();
  });

  test('loadAlertTriage clears an earlier failure', async () => {
    comp.alertTriageFailed = true;
    mockPapi('get', { data: { enabled: true } });
    await comp.loadAlertTriage(comp.$root.parameters.assistant);
    expect(item('alerttriage').state).toBe('done');
  });

  test('getChecklistItems all done', () => {
    expect(states()).toEqual({ onionai: 'done', agentic: 'done', alerttriage: 'done', twofactor: 'done', grid: 'done', detections: 'done' });
    expect(comp.getChecklistItems().every(i => i.link === null)).toBe(true);
  });

  test('getChecklistItems open, with a link for each', () => {
    comp.$root.parameters.assistant.enabled = false;
    comp.$root.user.totpStatus = '';
    comp.$root.statusByGridId[''] = { grid: { unhealthyNodeCount: 1 }, detections: engines({ suricata: { syncFailure: true } }) };

    expect(item('onionai')).toMatchObject({ state: 'open', link: '/config?s=soc.config.server.client.assistant.enabled' });
    expect(item('alerttriage')).toMatchObject({ state: 'needs-agentic', link: null });
    expect(item('twofactor')).toMatchObject({ state: 'open', link: '/settings?tab=security' });
    expect(item('grid')).toMatchObject({ state: 'open', link: '/grid', help: comp.i18n.homeChecklistGridOpen });
    expect(item('detections')).toMatchObject({ state: 'open', link: '/detections', help: comp.i18n.homeChecklistDetectionsOpen });

    comp.$root.parameters.assistant = { enabled: true, agentic: false };
    expect(item('agentic')).toMatchObject({ state: 'open', link: '/config?s=soc.config.server.modules.assistant.agentic' });
    expect(item('alerttriage').state).toBe('needs-agentic');
  });

  test('getChecklistItems alert triage link carries the automation id', () => {
    comp.alertTriageEnabled = false;
    expect(item('alerttriage').link).toBe('/agentstudio?tab=automations&automation=' + TRIAGE_ID);
  });

  test.each(ALL_PERMS)('getChecklistItems alert triage has no link without %s', (missing) => {
    comp.alertTriageEnabled = false;
    comp.$root.permissions = ALL_PERMS.filter(perm => perm !== missing);
    expect(item('alerttriage').link).toBeNull();
  });

  test('getChecklistItems asks for an administrator without the change permission', () => {
    comp.$root.permissions = ['config/read'];
    comp.$root.parameters.assistant.enabled = false;
    expect(item('onionai')).toMatchObject({ state: 'open', link: null, chip: comp.i18n.homeChecklistAskAdmin });
  });

  test('getChecklistItems pending while data loads', () => {
    comp.$root.user = null;
    comp.$root.statusByGridId = {};
    comp.alertTriageEnabled = null;
    expect(states()).toMatchObject({ alerttriage: 'pending', twofactor: 'pending', grid: 'pending', detections: 'pending' });
    expect(item('grid').help).toBe('');
  });

  test('getChecklistItems unknown', () => {
    comp.$root.detectionsEnabled = false;
    comp.$root.permissions = [];
    expect(states()).toMatchObject({ alerttriage: 'unknown', detections: 'unknown' });
    expect(item('alerttriage').help).toBe(comp.i18n.homeChecklistAlertTriageUnknown);
  });

  test('getChecklistItems ignores a failing subgrid', () => {
    comp.$root.statusByGridId.sub = { grid: { unhealthyNodeCount: 3 }, detections: engines({ strelka: { syncFailure: true } }) };
    expect(states()).toMatchObject({ grid: 'done', detections: 'done' });
  });

  test('getChecklistItems lists the Pro items last, and only when licensed', () => {
    const ids = () => comp.getChecklistItems().map(i => i.id);
    expect(ids()).toEqual(['grid', 'detections', 'twofactor', 'onionai', 'agentic', 'alerttriage']);

    comp.$root.isLicensed = () => false;
    expect(ids()).toEqual(['grid', 'detections', 'twofactor']);
    expect(comp.countChecklist(comp.getChecklistItems())).toEqual({ done: 3, count: 3, unknown: 0 });
  });

  test('checklistItems matches getChecklistItems', () => {
    comp.$root.user.totpStatus = '';
    expect(comp.checklistItems()).toHaveLength(6);
    expect(comp.checklistItems()).toEqual(comp.getChecklistItems());
  });

  test('countChecklist leaves out unknown', () => {
    expect(comp.countChecklist(withStates('done', 'open', 'pending', 'needs-agentic', 'unknown')))
      .toEqual({ done: 1, count: 4, unknown: 1 });
  });

  test('progress text and percent', () => {
    const items = withStates('done', 'open', 'unknown');
    expect(comp.formatChecklistProgress(items)).toBe('1 of 2 done');
    expect(comp.getChecklistPercent(items)).toBe(50);
    expect(comp.formatChecklistUncounted(items)).toBe('Not counted: 1');
    expect(comp.formatChecklistUncounted(withStates('done'))).toBe('');
    expect(comp.getChecklistPercent([])).toBe(0);
    expect(comp.formatVersion('in {version}')).toBe('in 4.0.0');
  });

  test('isChecklistCollapsed', () => {
    expect(comp.isChecklistCollapsed(withStates('done', 'unknown'))).toBe(true);
    expect(comp.isChecklistCollapsed(withStates('done', 'pending'))).toBe(true);
    ['open', 'needs-agentic'].forEach(state => {
      expect(comp.isChecklistCollapsed(withStates('done', 'pending', state))).toBe(false);
    });

    comp.showFullChecklist = true;
    expect(comp.isChecklistCollapsed(withStates('done'))).toBe(false);
    expect(comp.isChecklistSlim(withStates('done'))).toBe(true);
  });

  test('isChecklistDone and isChecklistSlim', () => {
    expect(comp.isChecklistDone(withStates('done', 'unknown'))).toBe(true);
    expect(comp.isChecklistDone(withStates('done', 'pending'))).toBe(false);
    expect(comp.isChecklistDone(withStates('unknown'))).toBe(false);
    expect(comp.isChecklistSlim(withStates('unknown'))).toBe(false);
  });

  test('getChecklistTitle', () => {
    expect(comp.getChecklistTitle(withStates('done'))).toBe('All set for Security Onion 4.0.0');
    expect(comp.getChecklistTitle(withStates('done', 'pending'))).toBe(comp.i18n.homeChecklistCheckingTitle);
    expect(comp.getChecklistTitle(withStates('pending', 'open'))).toBe('Get the most out of Security Onion 4.0.0');
  });

  test('hideNews hides only the news until the version changes and moves focus', () => {
    const checklistTitle = { focus: jest.fn() };
    const motd = { focus: jest.fn() };
    comp.$refs = { checklistTitle, motd };
    expect(comp.isNewsShown()).toBe(false);
    comp.whatsNew = '### News';
    expect(comp.isNewsShown()).toBe(true);

    comp.hideNews();

    expect(comp.isNewsShown()).toBe(false);
    expect(comp.isChecklistHidden()).toBe(false);
    expect(localStorage[NEWS_HIDDEN_KEY]).toBe('4.0.0');
    expect(checklistTitle.focus).toHaveBeenCalledTimes(1);
    expect(motd.focus).not.toHaveBeenCalled();

    comp.$root.version = '4.1.0';
    expect(comp.isNewsShown()).toBe(true);

    comp.$refs = { motd };
    comp.hideNews();
    expect(motd.focus).toHaveBeenCalledWith({ preventScroll: true });
  });

  test('hideChecklist hides until the version changes and moves focus', () => {
    const newsTitle = { focus: jest.fn() };
    const motd = { focus: jest.fn() };
    comp.$refs = { newsTitle, motd };
    expect(comp.isChecklistHidden()).toBe(false);

    comp.hideChecklist();

    expect(comp.isChecklistHidden()).toBe(true);
    expect(localStorage[HIDDEN_KEY]).toBe('4.0.0');
    expect(newsTitle.focus).toHaveBeenCalledTimes(1);
    expect(motd.focus).not.toHaveBeenCalled();

    comp.$root.version = '4.1.0';
    expect(comp.isChecklistHidden()).toBe(false);

    comp.$refs = { motd };
    comp.hideChecklist();
    expect(motd.focus).toHaveBeenCalledTimes(1);
  });
});