// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('../test_common.js');
require('../routes/assistant.js');
require('../routes/agentstudio.js');
require('./agentstudio-automations.js');

const fs = require('fs');
const path = require('path');

let page;
let comp;
let originalConsole;

const automations = components.find(c => c.name === 'agentstudio-automations').component;
const tmpl = fs.readFileSync(path.resolve(__dirname, '../../pages/agentstudio-automations.html'), 'utf8');

const ANALYST_PERMISSIONS = ['assistant/read', 'assistant/read_authored', 'assistant/write_authored', 'automations/read', 'events/read', 'memory/read_authored', 'memory/write_self'];
const SUPERUSER_PERMISSIONS = ANALYST_PERMISSIONS.concat(['config/read', 'config/write', 'memory/read_all', 'memory/read_global', 'memory/write_all', 'memory/write_global']);

const agenticParams = () => ({
  enabled: true,
  agentic: true,
  availableModels: [
    { id: 'model-a', displayName: 'Model A', adapter: 'soai', enabled: true, contextLimitLarge: 200000, contextLimitSmall: 8000 },
    { id: 'model-b', displayName: 'Model B', adapter: 'anthropic', enabled: true, contextLimitSmall: 8000 },
  ],
  availableSkills: [
    { name: 'hunt', tools: ['query', 'grid'], isSystem: true, enabled: true },
  ],
  availableAgents: [
    { name: 'Coordinator', isOrchestrator: true, allowedSkills: ['hunt'], canDelegateTo: ['Hunter'], isSystem: true, enabled: true },
    { name: 'Hunter', isOrchestrator: false, allowedSkills: ['hunt'], canDelegateTo: [], isSystem: false, enabled: true },
  ],
  availableTools: ['query', 'grid'],
  agentMapping: { Coordinator: 'model-a@soai', Hunter: 'model-b' },
});

const TRIAGE_ID = 'a1d3f5b7-9c2e-4e68-8b4a-6f0c2d9e7b13';
const CLOUDFLARE_ID = '7a3d8e41-2b5c-4f90-8d1e-6c2a9b4f3e08';
const CRITICAL_ID = 'd29f4c61-8a37-4b0e-9c52-3e1f7a6b8d04';

const alertTriageKind = () => ({
  name: 'alert_triage',
  displayName: 'Alert Triage',
  paramSchema: { json: {
    type: 'object',
    properties: {
      filter: { type: 'string', description: 'OQL search' },
      groupBy: { type: 'array', description: 'Group fields' },
      maxGroupsPerScan: { type: 'integer', description: 'Groups per scan', default: 25 },
      maxFailures: { type: 'integer', description: 'Failed runs', default: 3 },
      floor: { type: 'string', description: 'RFC3339 time' },
    },
    required: ['groupBy'],
  } },
});

const automationParams = () => Object.assign(agenticParams(), { availableAutomationKinds: [alertTriageKind()] });

const storedAutomations = () => [
  {
    id: TRIAGE_ID, displayName: 'Alert Triage', automationKind: 'alert_triage', isSystem: true, enabled: false,
    agent: 'Investigator', intervalSeconds: 300, userId: '',
    params: { groupBy: ['source.ip', 'rule.uuid', 'destination.ip'] },
  },
  {
    // Unknown kind.
    id: CLOUDFLARE_ID, displayName: 'Cloudflare Audit Logs', automationKind: 'cloudflare_audit', isSystem: false, enabled: true,
    agent: 'Orchestrator', intervalSeconds: 3600, userId: 'jsmith', params: {},
  },
  {
    id: CRITICAL_ID, displayName: 'Critical Alert Investigation', automationKind: 'alert_triage', isSystem: false, enabled: true,
    agent: 'Orchestrator', intervalSeconds: 900, userId: 'akhan',
    params: { filter: 'event.severity_label:critical', groupBy: ['rule.name'], maxGroupsPerScan: 10, maxFailures: 3 },
  },
];

const runHistory = (runs, extra = {}) => ({ data: Object.assign({ backlog: { pending: 0, running: 0, applying: 0 }, runs, hasMore: false }, extra) });

const seedAutomations = () => {
  page.initAssistant(automationParams());
  comp.setAutomations(storedAutomations());
};

const noActivity = () => ({ data: { generatedAt: '2026-09-30T10:00:00Z', runs: [] } });

const mockReload = (automations) => {
  mockPapi('get', { data: automations });
  automations.forEach(() => mockPapi('get', runHistory([])));
  mockPapi('get', noActivity());
};

const setQuery = (query) => {
  page.$route.query = query;
  comp.$route.query = query;
};

beforeEach(() => {
  originalConsole = { log: console.log, error: console.error, warn: console.warn };
  console.log = jest.fn();
  console.error = jest.fn();
  console.warn = jest.fn();

  page = getComponent('agentstudio');
  comp = getComponent('agentstudio-automations');
  comp.ctx = page;
  resetPapi();

  comp.$root.isLicensed = jest.fn().mockReturnValue(true);
  comp.$root.user = { id: 'admin-1', roles: ['superuser'] };
  comp.$root.permissions = SUPERUSER_PERMISSIONS;
  comp.$root.showError = jest.fn();
  comp.$root.startLoading = jest.fn();
  comp.$root.stopLoading = jest.fn();
  comp.$root.loadParameters = jest.fn();

  global.localStorage = { removeItem: jest.fn(key => { delete global.localStorage[key]; }) };
});

afterEach(() => {
  console.log = originalConsole.log;
  console.error = originalConsole.error;
  console.warn = originalConsole.warn;
});

test('the sort and run history page size persist under the Agent Studio keys', () => {
  page.saveSetting = jest.fn();

  comp.sortByAutomations = [{ key: 'agent', order: 'desc' }];
  comp.runItemsPerPage = 250;
  comp.saveLocalSettings();

  expect(page.saveSetting).toHaveBeenCalledWith('sortByAutomations', 'agent', 'displayName');
  expect(page.saveSetting).toHaveBeenCalledWith('sortDescAutomations', 'desc', 'asc');
  expect(page.saveSetting).toHaveBeenCalledWith('runItemsPerPage', 250, 10);

  localStorage['settings.agentstudio.sortByAutomations'] = 'intervalSeconds';
  localStorage['settings.agentstudio.sortDescAutomations'] = 'desc';
  localStorage['settings.agentstudio.runItemsPerPage'] = '50';
  comp.loadLocalSettings();
  expect(comp.sortByAutomations).toEqual([{ key: 'intervalSeconds', order: 'desc' }]);
  expect(comp.runItemsPerPage).toBe(50);
});

test('the interval hint names the scheduler\'s check interval', () => {
  const params = agenticParams();
  params.automationTickIntervalSeconds = 30;
  page.initAssistant(params);

  expect(comp.automationIntervalHelp()).toContain('30-second check interval');
});

test('automations load from the server, then each row\'s run history', async () => {
  page.initAssistant(automationParams());
  const get = mockPapi('get', { data: storedAutomations() });
  mockPapi('get', runHistory([]));
  mockPapi('get', runHistory([]));
  mockPapi('get', runHistory([{ id: 'r1', state: 'running', startTime: '2026-09-30T10:00:00Z' }]));

  await comp.loadAutomations();
  await Promise.resolve();

  expect(get).toHaveBeenCalledWith('assistant/automations');
  expect(get).toHaveBeenCalledWith('assistant/automations/' + CRITICAL_ID + '/runs', { params: { limit: 20, offset: 0 } });
  expect(comp.automations.map(a => a.id)).toEqual([TRIAGE_ID, CLOUDFLARE_ID, CRITICAL_ID]);
  expect(comp.automationTabs[TRIAGE_ID]).toBe('general');
  expect(comp.automationStatus(comp.automations[0])).toBe('idle');
  expect(comp.automationStatus(comp.automations[2])).toBe('running');
});

test('a failed automation list is reported', async () => {
  page.initAssistant(automationParams());
  mockPapi('get', null, new Error('boom'));

  await comp.loadAutomations();

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.automations).toEqual([]);
});

test('a failed history load is reported, and keeps what was already loaded', async () => {
  seedAutomations();
  const row = comp.automations[2];
  mockPapi('get', null, new Error('down'));

  await comp.loadAutomationRuns(row);
  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.automationRuns[row.id]).toBeUndefined();
  expect(comp.automationStatus(row)).toBe('', 'no status rather than a guess');

  const loaded = { runs: [{ id: 'r1', state: 'running' }], backlog: {}, hasMore: true };
  comp.automationRuns[row.id] = loaded;
  await comp.loadAutomationRuns(row, true);
  expect(comp.automationRuns[row.id]).toEqual(Object.assign({}, loaded, { loading: false }));
  expect(comp.automationStatus(row)).toBe('running');
});

test('a row\'s status is its latest run while in flight or failed, else idle', () => {
  seedAutomations();
  const row = comp.automations[2];
  expect(comp.automationStatus(row)).toBe('', 'blank until the history loads');

  const status = (state) => {
    comp.automationRuns[row.id] = { runs: [{ id: 'r', state, startTime: '2026-09-30T10:00:00Z' }] };
    return comp.automationStatus(row);
  };
  expect(status('queued')).toBe('queued');
  expect(status('running')).toBe('running');
  expect(status('failed')).toBe('failed');
  expect(status('succeeded')).toBe('idle');

  comp.automationRuns[row.id] = { runs: [] };
  expect(comp.automationStatus(row)).toBe('idle', 'never run');
  expect(comp.automationStatusLabel('succeeded')).toBe(comp.i18n.completed);
  expect(comp.automationStatusColor('failed')).toBe('error');
});

test('more runs append the next page, and the backlog lists only open states', async () => {
  seedAutomations();
  const row = comp.automations[2];
  const get = mockPapi('get', runHistory([{ id: 'r2' }, { id: 'r1' }], { hasMore: true, backlog: { pending: 3, running: 1, applying: 0 } }));
  mockPapi('get', runHistory([{ id: 'r0' }]));

  await comp.loadAutomationRuns(row);
  expect(comp.automationHistory(row).hasMore).toBe(true);
  expect(comp.automationBacklog(row)).toEqual([{ state: 'pending', count: 3 }, { state: 'running', count: 1 }]);

  await comp.loadAutomationRuns(row, true);
  expect(get).toHaveBeenLastCalledWith('assistant/automations/' + CRITICAL_ID + '/runs', { params: { limit: 20, offset: 2 } });
  expect(comp.automationHistory(row).runs.map(r => r.id)).toEqual(['r2', 'r1', 'r0']);
  expect(comp.automationHistory(row).hasMore).toBe(false);
});

test('a reload keeps the older pages already loaded', async () => {
  seedAutomations();
  const row = comp.automations[2];
  const loaded = Array.from({ length: 25 }, (_, i) => ({ id: 'r' + i }));
  comp.automationRuns[row.id] = { runs: loaded, backlog: {}, hasMore: true };
  const get = mockPapi('get', runHistory([{ id: 'new' }].concat(loaded.slice(0, 24)), { hasMore: true }));

  await comp.loadAutomationRuns(row, false, true);
  expect(get).toHaveBeenLastCalledWith('assistant/automations/' + CRITICAL_ID + '/runs', { params: { limit: 25, offset: 0 } });
  expect(comp.automationHistory(row).runs).toHaveLength(25);
  expect(comp.automationHistory(row).runs[0].id).toBe('new');
  expect(comp.automationHistory(row).hasMore).toBe(true);
});

test('run rows count their done and failed items', () => {
  const run = { itemCounts: { done: 4, failed: 1 } };

  expect(comp.runItemCount(run, 'done')).toBe(4);
  expect(comp.runItemCount(run, 'failed')).toBe(1);
  expect(comp.runItemCount({}, 'failed')).toBe(0);
});

test('a finished run opens in Agent Monitor\'s run history; one still going opens In Flight', () => {
  expect(comp.runMonitorLink({ id: 'run-1', state: 'failed' })).toEqual({ name: 'agentmonitor', query: { run: 'run-1' } });
  expect(comp.runMonitorLink({ id: 'run-2', state: 'succeeded' })).toEqual({ name: 'agentmonitor', query: { run: 'run-2' } });
  expect(comp.runMonitorLink({ id: 'run-3', state: 'running' })).toEqual({ name: 'agentmonitor' });
  expect(comp.runMonitorLink({ id: 'run-4', state: 'queued' })).toEqual({ name: 'agentmonitor' });
});

test('a link can open a specific automation, as Agent Monitor does, once the list loads', async () => {
  setQuery({ tab: 'automations', automation: TRIAGE_ID });
  page.initAssistant(automationParams());
  expect(page.tab).toBe('automations');

  mockPapi('get', { data: storedAutomations() });
  await comp.loadAutomations();

  expect(comp.expandedAutomations).toEqual([TRIAGE_ID]);
  expect(comp.automationDrafts[TRIAGE_ID]).toEqual(comp.automations[0]);
  expect(comp.automationDrafts[TRIAGE_ID]).not.toBe(comp.automations[0]);

  comp.openRouteAutomation();
  expect(comp.expandedAutomations).toEqual([TRIAGE_ID]);
});

test('an unknown automation in the link is ignored, but the tab still applies', () => {
  setQuery({ tab: 'automations', automation: 'no-such-automation' });
  seedAutomations();
  comp.openRouteAutomation();

  expect(page.tab).toBe('automations');
  expect(comp.expandedAutomations).toEqual([]);
});

test('the payload is the body the automation routes take, with server-stamped fields left out', () => {
  seedAutomations();

  expect(comp.automationPayload(comp.automations[0])).toEqual({
    displayName: 'Alert Triage',
    automationKind: 'alert_triage',
    agent: 'Investigator',
    enabled: false,
    intervalSeconds: 300,
    params: { groupBy: ['source.ip', 'rule.uuid', 'destination.ip'] },
    isSystem: true,
  });
  expect(comp.automationPayload(comp.automations[2]).isSystem).toBe(false);
});

test('an agent is always named, but only needs to be usable while enabled', () => {
  page.initAssistant(automationParams());
  const base = { displayName: 'x', automationKind: 'alert_triage', intervalSeconds: 60, params: { groupBy: ['rule.name'] } };

  expect(comp.automationValid({ ...base, agent: '' })).toBe(false, 'a custom automation must name one');
  expect(comp.automationValid({ ...base, agent: '', isSystem: true })).toBe(true, 'a built-in\'s blank agent is its shipped one');
  // Investigator isn't among the fixture agents.
  expect(comp.automationValid({ ...base, agent: 'Investigator', enabled: false })).toBe(true);
  expect(comp.automationValid({ ...base, agent: 'Investigator', enabled: true })).toBe(false);
  expect(comp.automationValid({ ...base, agent: 'Hunter', enabled: true })).toBe(true);
});

test('a stale agent stays listed for its automation', () => {
  seedAutomations();

  expect(comp.automationAgentChoices(comp.automations[0])).toEqual(['Coordinator', 'Hunter', 'Investigator']);
  expect(comp.automationAgentChoices({ agent: 'Hunter' })).toEqual(['Coordinator', 'Hunter']);
});

test('enabling with an agent that cannot run is refused before any save', async () => {
  seedAutomations();
  const put = mockPapi('put', {});

  await comp.toggleAutomationEnabled(comp.automations[0]);

  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.agentStudioAutomationAgentUnavailable);
  expect(put).not.toHaveBeenCalled();
  expect(comp.automations[0].enabled).toBe(false);
});

test('toggling saves the automation, then reloads the list', async () => {
  seedAutomations();
  const row = Object.assign({}, comp.automations[0], { agent: 'Hunter' });
  comp.setAutomations([row].concat(comp.automations.slice(1)));
  const put = mockPapi('put', {});
  const stored = storedAutomations();
  Object.assign(stored[0], { agent: 'Hunter', enabled: true, userId: 'me' });
  mockReload(stored);

  await comp.toggleAutomationEnabled(comp.automations[0]);

  expect(put).toHaveBeenCalledWith('assistant/automations/' + TRIAGE_ID, expect.objectContaining({ enabled: true, agent: 'Hunter', isSystem: true }));
  expect(comp.$root.papi.get).toHaveBeenCalledWith('assistant/automations');
  expect(comp.automations[0]).toMatchObject({ enabled: true, userId: 'me' });
});

test('a refused toggle leaves the row as it was', async () => {
  seedAutomations();
  mockPapi('put', null, new Error('ERROR_AUTOMATION_PARAMS_INVALID'));

  await comp.toggleAutomationEnabled(comp.automations[2]);

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.automations[2].enabled).toBe(true);
});

test('creators are shown by name once resolved', async () => {
  seedAutomations();
  comp.$root.getUserById = jest.fn(async () => ({ id: 'akhan', email: 'akhan@example.com' }));

  expect(comp.userLabel(comp.automations[0].userId)).toBe('', 'a built-in never saved has no creator');
  expect(comp.userLabel(comp.automations[2].userId)).toBe('akhan');
  await Promise.resolve();
  await Promise.resolve();
  expect(comp.userLabel(comp.automations[2].userId)).toBe('akhan@example.com');
  expect(comp.$root.getUserById).toHaveBeenCalledTimes(1);
});

test('params are shaped for the server\'s strict decoder', () => {
  page.initAssistant(automationParams());
  const a = {
    automationKind: 'alert_triage',
    params: { filter: '  ', groupBy: [' rule.name ', ''], maxGroupsPerScan: '', maxFailures: '5', floor: '2026-09-25T00:00:00Z', stray: 'x' },
  };

  expect(comp.automationParams(a)).toEqual({ groupBy: ['rule.name'], maxFailures: 5, floor: '2026-09-25T00:00:00Z' });

  expect(comp.automationParams({ automationKind: 'nope', params: { anything: 1 } })).toEqual({ anything: 1 });
});

test('kinds come from the server', () => {
  page.initAssistant(automationParams());
  expect(comp.automationKindItems()).toEqual([{ title: 'Alert Triage', value: 'alert_triage' }]);

  const params = agenticParams();
  params.availableAutomationKinds = [{ name: 'k', displayName: 'K', paramSchema: { json: { type: 'object', properties: {} } } }];
  page.initAssistant(params);
  expect(comp.automationKindItems()).toEqual([{ title: 'K', value: 'k' }]);
  expect(comp.automationKindLabel('alert_triage')).toBe('alert_triage', 'an unknown kind shows its name');

  page.initAssistant(agenticParams());
  expect(comp.automationKindItems()).toEqual([], 'none published, none offered');
});

test('the settings form is built from the kind\'s paramSchema, required fields first', () => {
  page.initAssistant(automationParams());
  const fields = comp.automationKindFields('alert_triage');

  expect(fields.map(f => f.key)).toEqual(['groupBy', 'filter', 'maxGroupsPerScan', 'maxFailures', 'floor']);
  expect(fields[0]).toMatchObject({ label: 'Group By', type: 'array', required: true });
  expect(fields[2]).toMatchObject({ label: 'Max Groups Per Scan', type: 'integer', default: 25, required: false });
  expect(comp.automationKindFields('nope')).toEqual([]);
  expect(comp.automationParamDefaults('alert_triage')).toEqual({ groupBy: [], filter: '', maxGroupsPerScan: 25, maxFailures: 3, floor: '' });
});

test('an automation is only valid when the server would accept it', () => {
  page.initAssistant(automationParams());
  const valid = { displayName: 'x', automationKind: 'alert_triage', agent: 'Hunter', intervalSeconds: 60, params: { groupBy: ['rule.name'] } };
  expect(comp.automationValid(valid)).toBe(true);

  expect(comp.automationValid({ ...valid, displayName: '  ' })).toBe(false);
  expect(comp.automationValid({ ...valid, displayName: 'x'.repeat(101) })).toBe(false);
  expect(comp.automationValid({ ...valid, intervalSeconds: 0 })).toBe(false);
  expect(comp.automationValid({ ...valid, agent: '' })).toBe(false);
  expect(comp.automationValid({ ...valid, params: { groupBy: [] } })).toBe(false, 'groupBy is required');
  expect(comp.automationValid({ ...valid, automationKind: 'nope' })).toBe(false, 'the server looks the kind up on every save');
});

test('an automation of an unknown kind cannot be toggled', async () => {
  seedAutomations();
  const put = mockPapi('put', {});

  await comp.toggleAutomationEnabled(comp.automations[1]);

  expect(put).not.toHaveBeenCalled();
  expect(comp.automations[1].enabled).toBe(true);
});

test('a system automation cannot be deleted, directly or through the confirmation', async () => {
  seedAutomations();
  const del = mockPapi('delete', {});

  await comp.removeAutomation(comp.automations[0]);
  page.confirmDelete('automation', comp.automations[0], () => comp.removeAutomation(comp.automations[0]));
  await page.performDelete();

  expect(del).not.toHaveBeenCalled();
  expect(comp.automations.length).toBe(3);
});

test('deleting a custom automation asks the page first and only proceeds on confirm', async () => {
  seedAutomations();
  const custom = comp.automations[2];
  comp.automationRuns[custom.id] = { runs: [] };
  const del = mockPapi('delete', {});
  mockReload(storedAutomations().slice(0, 2));
  const remove = () => comp.removeAutomation(custom);

  expect(tmpl).toContain('@click.stop="ctx.confirmDelete(\'automation\', item, () => removeAutomation(item))"');

  page.confirmDelete('automation', custom, remove);
  expect(page.confirmDeleteDialog).toBe(true);
  expect(page.deleteTarget).toEqual({ kind: 'automation', item: custom, remove });
  expect(page.deleteTitle()).toBe(page.i18n.agentStudioDeleteAutomationTitle);

  page.cancelDelete();
  expect(page.confirmDeleteDialog).toBe(false);
  expect(page.deleteTarget).toBeNull();
  expect(del).not.toHaveBeenCalled();

  page.confirmDelete('automation', custom, remove);
  await page.performDelete();
  expect(del).toHaveBeenCalledWith('assistant/automations/' + CRITICAL_ID);
  expect(page.confirmDeleteDialog).toBe(false);
  expect(comp.automations.map(a => a.id)).not.toContain(CRITICAL_ID);
  expect(comp.automationRuns[CRITICAL_ID]).toBeUndefined();
});

test('a failed delete keeps the automation', async () => {
  seedAutomations();
  mockPapi('delete', null, new Error('boom'));

  await comp.removeAutomation(comp.automations[2]);

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.automations.length).toBe(3);
});

test('formatInterval picks the largest whole unit', () => {
  expect(comp.formatInterval(45)).toBe('45 seconds');
  expect(comp.formatInterval(300)).toBe('5 minutes');
  expect(comp.formatInterval(3600)).toBe('1 hours');
  expect(comp.formatInterval(90)).toBe('90 seconds');
});

test('only enabled agents can handle an automation', () => {
  const params = agenticParams();
  params.availableAgents[1].enabled = false;
  page.initAssistant(params);

  expect(comp.automationAgentItems()).toEqual(['Coordinator']);
});

test('editing an automation goes through a draft and commits on save', async () => {
  seedAutomations();
  const row = comp.automations[2];
  const toggleExpand = jest.fn();
  const get = mockPapi('get', runHistory([]));

  comp.onToggleAutomation(row, toggleExpand, {});
  expect(toggleExpand).toHaveBeenCalled();
  expect(get).toHaveBeenCalledWith('assistant/automations/' + CRITICAL_ID + '/runs', { params: { limit: 20, offset: 0 } });
  expect(comp.automationDirty(row)).toBe(false);

  comp.automationDrafts[row.id].intervalSeconds = 600;
  comp.automationDrafts[row.id].params.maxGroupsPerScan = 5;
  // Enabled, so it needs a known agent to stay valid.
  comp.automationDrafts[row.id].agent = 'Hunter';
  expect(comp.automationDirty(row)).toBe(true);
  expect(comp.automations[2].intervalSeconds).toBe(900, 'the table shows the committed value until saved');
  expect(comp.automations[2].params.maxGroupsPerScan).toBe(10, 'params are drafted too');

  const saved = JSON.parse(JSON.stringify(comp.automationDrafts[row.id]));
  const put = mockPapi('put', {});
  mockReload([comp.automations[0], comp.automations[1], saved]);
  comp.expandedAutomations = [row.id];
  await comp.saveAutomation(row);

  expect(put).toHaveBeenCalledWith('assistant/automations/' + CRITICAL_ID, comp.automationPayload(saved));
  expect(comp.automations[2].intervalSeconds).toBe(600);
  expect(comp.automations[2].params.maxGroupsPerScan).toBe(5);
  expect(comp.expandedAutomations).toEqual([]);
  expect(comp.automationDrafts[row.id]).toBeUndefined();
});

test("a built-in's interval is editable and sent on save", async () => {
  seedAutomations();
  const row = comp.automations[0];
  comp.automationDrafts[row.id] = Object.assign(JSON.parse(JSON.stringify(row)), { intervalSeconds: 120 });
  comp.expandedAutomations = [row.id];
  expect(comp.automationDirty(row)).toBe(true);

  const put = mockPapi('put', {});
  const saved = Object.assign({}, storedAutomations()[0], { intervalSeconds: 120 });
  mockReload([saved].concat(storedAutomations().slice(1)));
  await comp.saveAutomation(row);

  expect(put).toHaveBeenCalledWith('assistant/automations/' + TRIAGE_ID, expect.objectContaining({ intervalSeconds: 120, isSystem: true }));
  expect(comp.automations[0].intervalSeconds).toBe(120);
  expect(comp.automationDrafts[row.id]).toBeUndefined();
});

test('a refused save keeps the editor open with its draft', async () => {
  seedAutomations();
  const row = comp.automations[2];
  comp.automationDrafts[row.id] = Object.assign(JSON.parse(JSON.stringify(row)), { agent: 'Hunter', intervalSeconds: 600 });
  comp.expandedAutomations = [row.id];
  mockPapi('put', null, new Error('ERROR_AUTOMATION_PARAMS_INVALID'));

  await comp.saveAutomation(row);

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.expandedAutomations).toEqual([row.id]);
  expect(comp.automationDrafts[row.id].intervalSeconds).toBe(600);
  expect(comp.automations[2].intervalSeconds).toBe(900);
});

test('an invalid draft is not saved', async () => {
  seedAutomations();
  const row = comp.automations[0];
  comp.automationDrafts[row.id] = JSON.parse(JSON.stringify(row));
  comp.automationDrafts[row.id].intervalSeconds = 0;
  const put = mockPapi('put', {});

  await comp.saveAutomation(row);

  expect(put).not.toHaveBeenCalled();
  expect(comp.automations[0].intervalSeconds).toBe(300);
  expect(comp.automationDrafts[row.id]).toBeDefined();
});

test('duplicating an automation creates a disabled custom copy', async () => {
  seedAutomations();
  const post = mockPapi('post', {});
  const copy = { id: 'new-id', displayName: 'Alert Triage (copy)', automationKind: 'alert_triage', isSystem: false, enabled: false };
  mockReload(storedAutomations().concat([copy]));

  await comp.duplicateAutomation(comp.automations[0]);

  const body = post.mock.calls[0][1];
  expect(post.mock.calls[0][0]).toBe('assistant/automations');
  expect(body).toMatchObject({ displayName: 'Alert Triage (copy)', isSystem: false, enabled: false, agent: 'Investigator' });
  expect(body.params).toEqual(comp.automations[0].params);
  expect(comp.automations[3].id).toBe('new-id');
});

test('creating an automation starts from the kind\'s defaults and needs what the server requires', async () => {
  seedAutomations();
  comp.showAddAutomation();
  expect(comp.createAutomationDialog).toBe(true);
  expect(comp.newAutomation).toMatchObject({ automationKind: 'alert_triage', agent: 'Coordinator', enabled: false });
  expect(comp.newAutomation.params.maxGroupsPerScan).toBe(25);

  const post = mockPapi('post', {});
  comp.newAutomation.displayName = ' Suricata Sweep ';
  await comp.saveNewAutomation();
  expect(post).not.toHaveBeenCalled();

  mockReload(storedAutomations().concat([{ id: 'new-id', displayName: 'Suricata Sweep' }]));
  comp.newAutomation.params.groupBy = ['rule.name'];
  comp.newAutomation.params.filter = 'event.module:suricata';
  await comp.saveNewAutomation();
  expect(post).toHaveBeenCalledWith('assistant/automations', expect.objectContaining({
    displayName: 'Suricata Sweep', isSystem: false, params: { groupBy: ['rule.name'], filter: 'event.module:suricata', maxGroupsPerScan: 25, maxFailures: 3 },
  }));
  expect(comp.createAutomationDialog).toBe(false);
  expect(page.tab).toBe('automations');
  expect(comp.automations[3].id).toBe('new-id');
});

test('a refused create keeps the dialog open', async () => {
  seedAutomations();
  comp.showAddAutomation();
  comp.newAutomation.displayName = 'x';
  comp.newAutomation.params.groupBy = ['rule.name'];
  mockPapi('post', null, new Error('boom'));

  await comp.saveNewAutomation();

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.createAutomationDialog).toBe(true);
  expect(comp.automations.length).toBe(3);
});

test('choosing another kind starts its settings over', () => {
  page.initAssistant(automationParams());
  comp.showAddAutomation();
  comp.newAutomation.params.filter = 'x';

  comp.onNewAutomationKind('alert_triage');

  expect(comp.newAutomation.params.filter).toBe('');
});

test('last and next run come from the latest run, and next only while enabled', () => {
  seedAutomations();
  comp.$root.formatDateTime = jest.fn(d => d);

  const row = comp.automations[1];
  comp.automationRuns[row.id] = { runs: [{ id: 'r1', state: 'succeeded', startTime: '2026-09-30T10:00:00.000Z' }] };
  expect(comp.automationLastRun(row)).toBe('2026-09-30T10:00:00.000Z');
  expect(comp.automationNextRun(row)).toBe('2026-09-30T11:00:00.000Z');

  expect(comp.automationNextRun(comp.automations[0])).toBe('', 'disabled and never run');
  expect(comp.automationLastRun(comp.automations[0])).toBe(comp.i18n.never);
});

describe('run now and stop', () => {
  const RUN_A = '3f1a7c0e-9b21-4d8a-bc55-2e77a1f0c934';
  const RUN_B = '6d2b9e10-4c7f-4a3e-9b8d-1f0e2c3a4b5c';
  const onTab = automations.watch['ctx.tab'].handler;

  const snapshot = (generatedAt, runs) => ({ generatedAt, runs });
  const running = (id, extra = {}) => Object.assign({ id, automationId: CRITICAL_ID, state: 'running' }, extra);
  const row = () => comp.automations[2];
  const deferred = () => {
    let resolve, reject;
    const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
    return { promise, resolve, reject };
  };

  beforeEach(() => {
    comp.$root.subscribe = jest.fn();
    comp.$root.unsubscribe = jest.fn();
    seedAutomations();
  });

  test.each([
    ['stopped, from history', [{ id: RUN_A, state: 'stopped' }], undefined, 'stopped'],
    ['stopping, from activity', [{ id: RUN_A, state: 'stopped' }], running(RUN_B, { stoppedBy: 'admin-1' }), 'stopping'],
  ])('a row\'s status shows %s', (_, runs, active, expected) => {
    comp.automationRuns[CRITICAL_ID] = { runs };
    if (active) comp.activeRuns[CRITICAL_ID] = active;
    expect(comp.automationStatus(row())).toBe(expected);
  });

  test.each([
    ['stopping', 'Stopping', 'warning'],
    // Nothing failed.
    ['stopped', 'Stopped', ''],
  ])('the %s status has its own label and color', (state, label, color) => {
    expect(comp.automationStatusLabel(state)).toBe(label);
    expect(comp.automationStatusColor(state)).toBe(color);
  });

  test.each([
    ['nothing, the latest run finished', { id: RUN_A, state: 'succeeded' }, undefined, undefined, false],
    ['the latest run, stopping', { id: RUN_A, state: 'running', stoppedBy: 'admin-1' }, undefined, RUN_A, true],
    ['activity over the latest run', { id: RUN_A, state: 'running', stoppedBy: 'admin-1' }, running(RUN_B), RUN_B, false],
  ])('in flight and stopping come from %s', (_, latest, active, runId, stopping) => {
    comp.automationRuns[CRITICAL_ID] = { runs: [latest] };
    if (active) comp.activeRuns[CRITICAL_ID] = active;
    expect(comp.automationInFlight(row())).toBe(!!runId);
    expect((comp.inFlightAutomationRun(row()) || {}).id).toBe(runId);
    expect(comp.automationStopping(row())).toBe(stopping);
  });

  test.each([
    ['nothing in flight starts a run', undefined, false, 'run'],
    ['a run in flight opens Stop', running(RUN_A), false, 'stop'],
    ['a stopping run reopens Stop', running(RUN_A, { stoppedBy: 'admin-1' }), false, 'stop'],
    ['a pending request ignores the click', running(RUN_A, { stoppedBy: 'admin-1' }), true, 'none'],
  ])('the action button: %s', (_, active, pending, action) => {
    comp.runAutomationNow = jest.fn();
    comp.openStopAutomation = jest.fn();
    comp.automationRuns[CRITICAL_ID] = { runs: [] };
    if (active) comp.activeRuns[CRITICAL_ID] = active;
    if (pending) comp.actionPending[CRITICAL_ID] = true;

    comp.onAutomationAction(row(), {});

    expect(comp.runAutomationNow).toHaveBeenCalledTimes(action === 'run' ? 1 : 0);
    if (action === 'run') expect(comp.runAutomationNow).toHaveBeenCalledWith(row());
    expect(comp.openStopAutomation).toHaveBeenCalledTimes(action === 'stop' ? 1 : 0);
  });

  test.each([
    ['a superuser', SUPERUSER_PERMISSIONS, 8],
    ['an analyst', ANALYST_PERMISSIONS, 7],
    ['permissions not loaded yet', [], 7],
  ])('the Manual Control column shows only for users who can change automations: %s', (_, permissions, count) => {
    comp.$root.permissions = permissions;
    const headers = comp.automationHeaders();
    expect(headers.length).toBe(count);
    expect(headers[6]).toEqual(expect.objectContaining({ title: 'Auto Start', value: 'enabled' }));
    if (count === 8) expect(headers[7]).toEqual(expect.objectContaining({ title: 'Manual Control', value: 'actions', sortable: false }));
    else expect(headers.map(h => h.value)).not.toContain('actions');
  });

  test('the Manual Control button is a row cell for users who can change automations', () => {
    const cell = tmpl.match(/<td v-if="ctx\.canEditConfig\(\)">\s*<v-btn[^>]*onAutomationAction[^>]*>/);
    expect(cell).not.toBeNull();
    expect(cell[0]).toContain('v-bind="automationActionProps(item)"');
    // aria-disabled, not disabled: a disabled button loses focus.
    expect(cell[0]).toContain(':aria-disabled="actionPending[item.id]');
    expect(cell[0]).not.toMatch(/\s:disabled=/);
    expect(tmpl).toContain(':colspan="automationHeaders.length"');
  });

  test.each([
    ['idle', undefined, { text: 'Start', title: 'Start', color: 'primary', prependIcon: 'fa-play', 'data-aid': 'agentstudio_automation_run_' + CRITICAL_ID }],
    ['running', running(RUN_A), { text: 'Stop', title: 'Stop', color: 'error', prependIcon: 'fa-stop', 'data-aid': 'agentstudio_automation_stop_' + CRITICAL_ID }],
  ])('the Manual Control button reads and looks right while %s', (_, active, expected) => {
    comp.automationRuns[CRITICAL_ID] = { runs: [] };
    if (active) comp.activeRuns[CRITICAL_ID] = active;
    expect(comp.automationActionProps(row())).toEqual(expected);
  });

  test.each([
    ['idle', undefined, true, 'Start Critical Alert Investigation'],
    ['running', running(RUN_A), true, 'Stop the current run of Critical Alert Investigation'],
    ['stopping, on', running(RUN_A, { stoppedBy: 'admin-1' }), true, 'Stop Critical Alert Investigation again or turn it off'],
    ['stopping, off', running(RUN_A, { stoppedBy: 'admin-1' }), false, 'Stop Critical Alert Investigation again'],
  ])('each row\'s button names its automation when %s', (_, active, enabled, expected) => {
    comp.automationRuns[CRITICAL_ID] = { runs: [] };
    if (active) comp.activeRuns[CRITICAL_ID] = active;
    expect(comp.automationActionLabel(Object.assign({}, row(), { enabled }))).toBe(expected);
  });

  test('the tab watch runs when the tab first mounts', () => {
    expect(automations.watch['ctx.tab'].immediate).toBe(true);
  });

  test('opening the Automations tab loads activity and subscribes; leaving unsubscribes', async () => {
    page.initAssistant(automationParams());
    mockReload(storedAutomations());

    page.tab = 'automations';
    onTab.call(comp, 'automations');
    await Promise.resolve();
    await Promise.resolve();

    expect(comp.$root.papi.get).toHaveBeenCalledWith('assistant/automations/activity');
    expect(comp.$root.subscribe).toHaveBeenCalledWith('assistant:automation', comp.onAutomationActivity);

    onTab.call(comp, 'agents');
    expect(comp.$root.unsubscribe).toHaveBeenCalledWith('assistant:automation', comp.onAutomationActivity);
  });

  test('leaving the tab while the list loads starts no live updates', async () => {
    page.initAssistant(automationParams());
    const list = deferred();
    comp.$root.papi.get = jest.fn(url => url === 'assistant/automations' ? list.promise : runHistory([]));

    page.tab = 'automations';
    const loading = comp.loadAutomations();
    page.tab = 'agents';
    onTab.call(comp, 'agents');
    list.resolve({ data: storedAutomations() });
    await loading;

    expect(comp.$root.subscribe).not.toHaveBeenCalledWith('assistant:automation', expect.anything());
    expect(comp.automationLive).toBe(false);
    expect(comp.$root.papi.get).not.toHaveBeenCalledWith('assistant/automations/activity');
  });

  test('another tab or a non-agentic grid starts no live updates', async () => {
    page.initAssistant(automationParams());
    onTab.call(comp, 'skills');
    expect(comp.$root.subscribe).not.toHaveBeenCalledWith('assistant:automation', expect.anything());

    page.agentic = false;
    await comp.loadAutomations();
    expect(comp.$root.subscribe).not.toHaveBeenCalledWith('assistant:automation', expect.anything());
  });

  test('reconnecting reloads activity only while live; unmounting unsubscribes', () => {
    comp.loadAutomationActivity = jest.fn();
    const onConnected = automations.watch['$root.connected'];

    onConnected.call(comp, true);
    expect(comp.loadAutomationActivity).not.toHaveBeenCalled();

    comp.automationLive = true;
    onConnected.call(comp, false);
    expect(comp.loadAutomationActivity).not.toHaveBeenCalled();
    onConnected.call(comp, true);
    expect(comp.loadAutomationActivity).toHaveBeenCalledTimes(1);

    automations.beforeUnmount.call(comp);
    expect(comp.$root.unsubscribe).toHaveBeenCalledWith('assistant:automation', comp.onAutomationActivity);
    expect(comp.automationLive).toBe(false);
  });

  test('a run that leaves the snapshot reloads its history; a stale snapshot is ignored', async () => {
    comp.automationRuns[CRITICAL_ID] = { runs: [] };
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:05Z', [running(RUN_A)]));
    expect(comp.activeRuns[CRITICAL_ID].id).toBe(RUN_A);

    comp.onAutomationActivity(snapshot('2026-09-30T10:00:01Z', []));
    expect(comp.activeRuns[CRITICAL_ID].id).toBe(RUN_A, 'older than what is shown');

    const get = mockPapi('get', runHistory([{ id: RUN_A, state: 'succeeded' }]));
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:09Z', []));
    await Promise.resolve();

    expect(comp.activeRuns[CRITICAL_ID]).toBeUndefined();
    expect(get).toHaveBeenCalledWith('assistant/automations/' + CRITICAL_ID + '/runs', { params: { limit: 20, offset: 0 } });
    expect(comp.automationInFlight(row())).toBe(false);
  });

  test('a run leaving while its history loads still reloads it, and the older response is dropped', async () => {
    const first = deferred();
    const second = deferred();
    comp.$root.papi.get = jest.fn().mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);

    comp.activeRuns[CRITICAL_ID] = running(RUN_A);
    const older = comp.loadAutomationRuns(row());
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:09Z', []));
    expect(comp.$root.papi.get).toHaveBeenCalledTimes(2);

    second.resolve(runHistory([{ id: RUN_A, state: 'succeeded' }]));
    await Promise.resolve();
    await Promise.resolve();
    first.resolve(runHistory([{ id: RUN_A, state: 'running' }]));
    await older;

    expect(comp.latestAutomationRun(row()).state).toBe('succeeded');
    expect(comp.automationInFlight(row())).toBe(false);
  });

  test('Run now posts, shows the run, reloads its history, and stops loading in finally', async () => {
    const post = mockPapi('post', { data: running(RUN_A, { startedBy: 'admin-1' }) });
    mockPapi('get', runHistory([{ id: RUN_A, state: 'running' }]));

    await comp.runAutomationNow(row());

    expect(post).toHaveBeenCalledWith('assistant/automations/' + CRITICAL_ID + '/runs');
    expect(comp.activeRuns[CRITICAL_ID].id).toBe(RUN_A);
    expect(comp.automationAnnouncement).toBe('Critical Alert Investigation started.');
    expect(comp.$root.startLoading).toHaveBeenCalled();
    expect(comp.$root.stopLoading).toHaveBeenCalled();
    expect(comp.actionPending[CRITICAL_ID]).toBeUndefined();
  });

  test('a refused Run now shows the error and clears the pending flag', async () => {
    mockPapi('post', null, new Error('ERROR_AUTOMATION_RUN_IN_FLIGHT'));

    await comp.runAutomationNow(row());

    expect(comp.$root.showError).toHaveBeenCalled();
    expect(comp.$root.stopLoading).toHaveBeenCalled();
    expect(comp.actionPending[CRITICAL_ID]).toBeUndefined();
  });

  test('two Run now clicks before the first answers make one request', async () => {
    const pending = deferred();
    comp.$root.papi.post = jest.fn(() => pending.promise);
    mockPapi('get', runHistory([]));

    const first = comp.runAutomationNow(row());
    expect(comp.actionPending[CRITICAL_ID]).toBe(true);
    await comp.runAutomationNow(row());
    pending.resolve({ data: running(RUN_A) });
    await first;

    expect(comp.$root.papi.post).toHaveBeenCalledTimes(1);
  });

  // Pushes are batched, so a run that opens and closes inside one window never appears in one.
  test('a run that ended before its history reloaded doesn\'t leave the row showing Stop', async () => {
    mockPapi('post', { data: running(RUN_A) });
    mockPapi('get', runHistory([{ id: RUN_A, state: 'succeeded' }]));

    await comp.runAutomationNow(row());

    expect(comp.activeRuns[CRITICAL_ID]).toBeUndefined();
    expect(comp.automationInFlight(row())).toBe(false);
  });

  test('after Run now with no push, Stop names the returned run, and the run leaving reloads its history', async () => {
    mockPapi('post', { data: running(RUN_A) });
    mockPapi('get', runHistory([{ id: RUN_A, state: 'running' }]));
    await comp.runAutomationNow(row());

    comp.openStopAutomation(row(), {});
    expect(comp.stopAutomationTarget).toEqual({ id: CRITICAL_ID, name: 'Critical Alert Investigation', enabled: true, runId: RUN_A });

    const post = mockPapi('post', {});
    mockPapi('get', { data: snapshot('2026-09-30T10:00:05Z', [running(RUN_A, { stoppedBy: 'admin-1' })]) });
    await comp.stopAutomation(false);
    expect(post).toHaveBeenLastCalledWith('assistant/automations/' + CRITICAL_ID + '/runs/' + RUN_A + '/stop', { disable: false });
    expect(comp.automationStopping(row())).toBe(true);

    const get = mockPapi('get', runHistory([{ id: RUN_A, state: 'stopped' }]));
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:09Z', []));
    await Promise.resolve();
    expect(get).toHaveBeenLastCalledWith('assistant/automations/' + CRITICAL_ID + '/runs', { params: { limit: 20, offset: 0 } });
  });

  test('with no activity, Stop names the latest in-flight run from history', () => {
    comp.automationRuns[CRITICAL_ID] = { runs: [{ id: RUN_B, state: 'running' }] };

    comp.openStopAutomation(row(), {});

    expect(comp.stopAutomationTarget.runId).toBe(RUN_B);
    expect(comp.showStopDialog).toBe(true);
  });

  // The push that predates the run drops it from activity, but the history the reload brings back still has it in flight.
  test('a push without the run that lands before Run now answers doesn\'t strand the row', async () => {
    const posted = deferred();
    comp.$root.papi.post = jest.fn(() => posted.promise);
    const inFlightHistory = deferred();
    comp.$root.papi.get = jest.fn()
      .mockReturnValueOnce(inFlightHistory.promise)
      .mockReturnValueOnce(runHistory([{ id: RUN_A, state: 'running' }]))
      .mockReturnValueOnce(runHistory([{ id: RUN_A, state: 'succeeded' }]));

    const older = comp.loadAutomationRuns(row());
    const started = comp.runAutomationNow(row());
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:01Z', []));
    posted.resolve({ data: running(RUN_A) });
    await started;
    inFlightHistory.resolve(runHistory([]));
    await older;

    expect(comp.automationInFlight(row())).toBe(true);

    comp.onAutomationActivity(snapshot('2026-09-30T10:00:09Z', []));
    await Promise.resolve();
    await Promise.resolve();

    expect(comp.automationInFlight(row())).toBe(false);
  });

  test('Stop posts the run the dialog opened for, even after a push replaced it', async () => {
    comp.activeRuns[CRITICAL_ID] = running(RUN_A);
    comp.openStopAutomation(row(), {});
    mockPapi('get', runHistory([]));
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:09Z', [running(RUN_B)]));

    const conflict = new Error('ERROR_AUTOMATION_RUN_NOT_IN_FLIGHT');
    const post = mockPapi('post', null, conflict);
    await comp.stopAutomation(false);

    expect(post).toHaveBeenCalledWith('assistant/automations/' + CRITICAL_ID + '/runs/' + RUN_A + '/stop', { disable: false });
    expect(comp.$root.showError).toHaveBeenCalledWith(conflict);
    expect(comp.$root.stopLoading).toHaveBeenCalled();
  });

  test('Stop and turn off posts the dialog\'s run with disable, after the run is gone too', async () => {
    comp.activeRuns[CRITICAL_ID] = running(RUN_A);
    comp.openStopAutomation(row(), {});
    mockPapi('get', runHistory([]));
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:09Z', []));

    const post = mockPapi('post', {});
    const get = mockPapi('get', { data: snapshot('2026-09-30T10:00:12Z', []) });
    comp.loadAutomations = jest.fn();
    await comp.stopAutomation(true);

    expect(post).toHaveBeenCalledWith('assistant/automations/' + CRITICAL_ID + '/runs/' + RUN_A + '/stop', { disable: true });
    expect(get).toHaveBeenLastCalledWith('assistant/automations/activity');
    expect(comp.loadAutomations).toHaveBeenCalledTimes(1);
    expect(comp.automationAnnouncement).toBe('Critical Alert Investigation stopped.');
    expect(comp.stopRequested).toEqual({});
  });

  test('a run whose close was pushed before Stop answered is announced, and a later run closing is not', async () => {
    comp.activeRuns[CRITICAL_ID] = running(RUN_A);
    comp.openStopAutomation(row(), {});
    const posted = deferred();
    comp.$root.papi.post = jest.fn(() => posted.promise);
    comp.loadAutomations = jest.fn();
    mockPapi('get', runHistory([]));

    const stopping = comp.stopAutomation(true);
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:09Z', []));
    mockPapi('get', { data: snapshot('2026-09-30T10:00:10Z', []) });
    posted.resolve({});
    await stopping;

    expect(comp.automationAnnouncement).toBe('Critical Alert Investigation stopped.');
    expect(comp.stopRequested).toEqual({});

    comp.activeRuns[CRITICAL_ID] = running(RUN_B);
    comp.automationAnnouncement = '';
    mockPapi('get', runHistory([]));
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:20Z', []));

    expect(comp.automationAnnouncement).toBe('');
  });

  // History read before the run closed, activity after: the row offers Stop for a run that has ended.
  test('a refused Stop reloads activity, so a row whose run already ended stops offering Stop', async () => {
    comp.automationRuns[CRITICAL_ID] = { runs: [running(RUN_A)] };
    comp.openStopAutomation(row(), {});
    mockPapi('post', null, new Error('ERROR_AUTOMATION_RUN_NOT_IN_FLIGHT'));
    comp.$root.papi.get = jest.fn(url => url === 'assistant/automations/activity'
      ? { data: snapshot('2026-09-30T10:00:30Z', []) }
      : runHistory([{ id: RUN_A, state: 'succeeded' }]));

    await comp.stopAutomation(false);
    await Promise.resolve();

    expect(comp.$root.showError).toHaveBeenCalled();
    expect(comp.$root.papi.get).toHaveBeenCalledWith('assistant/automations/activity');
    expect(comp.automationInFlight(row())).toBe(false);
  });

  test('turning off reloads the list even when it fails; a plain Stop doesn\'t reload it', async () => {
    comp.activeRuns[CRITICAL_ID] = running(RUN_A);
    comp.openStopAutomation(row(), {});
    comp.loadAutomations = jest.fn();

    mockPapi('post', null, new Error('salt is down'));
    await comp.stopAutomation(true);
    expect(comp.loadAutomations).toHaveBeenCalledTimes(1);
    expect(comp.actionPending[CRITICAL_ID]).toBeUndefined();

    resetPapi();
    mockPapi('post', {});
    mockPapi('get', { data: snapshot('2026-09-30T10:00:05Z', [running(RUN_A)]) });
    await comp.stopAutomation(false);
    expect(comp.loadAutomations).toHaveBeenCalledTimes(1);
  });

  test('Stop and turn off with the editor open leaves the draft off, so a later save doesn\'t turn it back on', async () => {
    comp.activeRuns[CRITICAL_ID] = running(RUN_A);
    mockPapi('get', runHistory([]));
    comp.onToggleAutomation(row(), jest.fn(), {});
    expect(comp.automationDrafts[CRITICAL_ID].enabled).toBe(true);
    comp.openStopAutomation(row(), {});

    const reloaded = storedAutomations();
    reloaded[2].enabled = false;
    comp.$root.papi.get = jest.fn(url => {
      if (url === 'assistant/automations') return { data: reloaded };
      if (url === 'assistant/automations/activity') return { data: snapshot('2026-09-30T10:00:12Z', []) };
      return runHistory([]);
    });
    mockPapi('post', {});
    await comp.stopAutomation(true);

    expect(row().enabled).toBe(false);
    expect(comp.automationDrafts[CRITICAL_ID].enabled).toBe(false);
    expect(comp.automationDirty(row())).toBe(false);

    comp.automationDrafts[CRITICAL_ID].intervalSeconds = 600;
    const put = mockPapi('put', {});
    await comp.saveAutomation(row());

    expect(put).toHaveBeenCalledWith('assistant/automations/' + CRITICAL_ID, expect.objectContaining({ enabled: false, intervalSeconds: 600 }));
  });

  test('a reload keeps a draft\'s edits but takes the server\'s enabled', () => {
    mockPapi('get', runHistory([]));
    comp.onToggleAutomation(row(), jest.fn(), {});
    comp.automationDrafts[CRITICAL_ID].intervalSeconds = 600;

    const reloaded = storedAutomations();
    reloaded[2].enabled = false;
    comp.setAutomations(reloaded);

    expect(comp.automationDrafts[CRITICAL_ID].enabled).toBe(false);
    expect(comp.automationDrafts[CRITICAL_ID].intervalSeconds).toBe(600);
  });

  test('the status region announces a run started, stopping, and stopped', async () => {
    comp.activeRuns[CRITICAL_ID] = running(RUN_A);
    comp.openStopAutomation(row(), {});
    mockPapi('post', {});
    mockPapi('get', { data: snapshot('2026-09-30T10:00:05Z', [running(RUN_A, { stoppedBy: 'admin-1' })]) });

    await comp.stopAutomation(false);
    expect(comp.automationAnnouncement).toBe('Critical Alert Investigation is stopping.');
    expect(comp.stopRequested).toEqual({ [RUN_A]: 'Critical Alert Investigation' });

    mockPapi('get', runHistory([]));
    comp.onAutomationActivity(snapshot('2026-09-30T10:00:09Z', []));
    expect(comp.automationAnnouncement).toBe('Critical Alert Investigation stopped.');

    expect(tmpl).toMatch(/<div class="d-sr-only" role="status" aria-live="polite"[^>]*>\{\{ automationAnnouncement \}\}<\/div>/);
  });

  test('a scheduled run closing is not announced', () => {
    comp.activeRuns[CRITICAL_ID] = running(RUN_A);
    comp.automationAnnouncement = '';
    mockPapi('get', runHistory([]));

    comp.onAutomationActivity(snapshot('2026-09-30T10:00:09Z', []));

    expect(comp.automationAnnouncement).toBe('');
  });

  test('focus returns to the row\'s button when the dialog closes', () => {
    const button = { focus: jest.fn() };
    comp.activeRuns[CRITICAL_ID] = running(RUN_A);
    comp.openStopAutomation(row(), { currentTarget: button });

    automations.watch.showStopDialog.call(comp, true);
    expect(button.focus).not.toHaveBeenCalled();

    automations.watch.showStopDialog.call(comp, false);
    expect(button.focus).toHaveBeenCalledTimes(1);
  });

  test('the run table has a Started by column', () => {
    expect(comp.runHeaders.map(h => h.key)).toEqual(['starttime', 'startedby', 'done', 'failed', 'state', 'actions']);
  });

  test.each([
    ['runStartedByLabel', 'a scheduled run', { state: 'succeeded' }, 'Schedule'],
    ['runStartedByLabel', 'a manual run', { state: 'succeeded', startedBy: 'admin-1' }, 'Admin'],
    ['runOutcomeLabel', 'a stopped run with a stopper', { state: 'stopped', stoppedBy: 'admin-1' }, 'Stopped by Admin'],
    ['runOutcomeLabel', 'a stopped run without one', { state: 'stopped' }, 'Stopped'],
    ['runOutcomeLabel', 'a failed run', { state: 'failed' }, 'Failed'],
  ])('%s for %s', (fn, _, run, expected) => {
    comp.creatorNames['admin-1'] = 'Admin';
    expect(comp[fn](run)).toBe(expected);
  });

  test('a stopped run opens in Agent Monitor\'s run history', () => {
    expect(comp.runMonitorLink({ id: RUN_A, state: 'stopped' })).toEqual({ name: 'agentmonitor', query: { run: RUN_A } });
  });

  test('the Stop dialog is placed once, bound to the target', () => {
    expect(tmpl.match(/<automation-stop-dialog/g)).toHaveLength(1);
    expect(tmpl).toContain('v-model="showStopDialog"');
    expect(tmpl).toContain('@stop="stopAutomation($event.disable)"');
  });
});
