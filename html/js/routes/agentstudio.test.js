// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('../test_common.js');
require('./assistant.js');
require('./agentstudio.js');

let comp;
let originalConsole;
let mockLocalStorage;

// The permissions this page checks, as the default roles hold them.
const ANALYST_PERMISSIONS = ['assistant/read', 'assistant/read_authored', 'assistant/write_authored', 'automations/read', 'events/read', 'memory/read_authored', 'memory/write_self'];
const AUDITOR_PERMISSIONS = ['assistant/read', 'assistant/read_authored', 'automations/read', 'events/read', 'memory/read_all', 'memory/read_authored', 'memory/read_global'];
const SUPERUSER_PERMISSIONS = ANALYST_PERMISSIONS.concat(['config/read', 'config/write', 'memory/read_all', 'memory/read_global', 'memory/write_all', 'memory/write_global']);

// Assistant client parameters for an enabled, licensed, agentic deployment.
const agenticParams = () => ({
  enabled: true,
  agentic: true,
  availableModels: [
    { id: 'model-a', displayName: 'Model A', adapter: 'soai', enabled: true, contextLimitLarge: 200000, contextLimitSmall: 8000 },
    { id: 'model-b', displayName: 'Model B', adapter: 'anthropic', enabled: true, contextLimitSmall: 8000 },
  ],
  availableSkills: [
    // additionalPrompt is intentionally never sent by the backend; include it here
    // to prove the mapping drops it.
    { name: 'hunt', tools: ['query', 'grid'], additionalPrompt: 'should not surface', isSystem: true, enabled: true, personaAddendum: 'narrow queries' },
    { name: 'cases', tools: ['createCase'], isSystem: false, enabled: true },
  ],
  availableAgents: [
    { name: 'Coordinator', isOrchestrator: true, allowedSkills: ['hunt'], canDelegateTo: ['Hunter'], agentDescription: 'Routes work', isSystem: true, enabled: true, personaAddendum: 'be brief', maxConcurrentInstances: 1 },
    { name: 'Hunter', isOrchestrator: false, allowedSkills: ['hunt', 'cases'], canDelegateTo: [], agentDescription: 'Hunts', isSystem: false, enabled: true, maxConcurrentInstances: 2 },
  ],
  availableTools: ['query', 'grid', 'createCase'],
  agentMapping: { Coordinator: 'model-a@soai', Hunter: 'model-b' },
});

// Captures what a save wrote: the endpoint it hit and the single row it sent.
const savedRow = (putMock, call = 0) => ({
  url: putMock.mock.calls[call][0],
  row: putMock.mock.calls[call][1],
});

// mockPapi reuses the same jest.fn, so later calls accumulate on one mock.
const lastSavedRow = (putMock) => savedRow(putMock, putMock.mock.calls.length - 1);



beforeEach(() => {
  originalConsole = { log: console.log, error: console.error, warn: console.warn };
  console.log = jest.fn();
  console.error = jest.fn();
  console.warn = jest.fn();

  comp = getComponent("agentstudio");
  resetPapi();

  comp.$root.isLicensed = jest.fn().mockReturnValue(true);
  comp.$root.user = { id: 'admin-1', roles: ['superuser'] };
  comp.$root.permissions = SUPERUSER_PERMISSIONS;
  comp.$root.showError = jest.fn();
  comp.$root.startLoading = jest.fn();
  comp.$root.stopLoading = jest.fn();
  comp.$root.loadParameters = jest.fn();

  // Mock localStorage backed by a plain object, honoring both property access
  // and removeItem, so save/load settings tests can assert against it.
  const storageData = {};
  const localStorageMock = {
    removeItem: jest.fn((key) => { delete storageData[key]; }),
  };
  global.localStorage = new Proxy(localStorageMock, {
    get(target, prop) {
      if (typeof prop === 'string' && prop.startsWith('settings.')) {
        return storageData[prop];
      }
      return target[prop];
    },
    set(target, prop, value) {
      if (typeof prop === 'string' && prop.startsWith('settings.')) {
        storageData[prop] = String(value);
        return true;
      }
      target[prop] = value;
      return true;
    },
    deleteProperty(target, prop) {
      delete storageData[prop];
      return true;
    }
  });
  mockLocalStorage = global.localStorage;
});

afterEach(() => {
  console.log = originalConsole.log;
  console.error = originalConsole.error;
  console.warn = originalConsole.warn;
});

test('reload starts the loading spinner and requests the assistant parameters', () => {
  comp.reload();

  expect(comp.$root.startLoading).toHaveBeenCalled();
  expect(comp.$root.loadParameters).toHaveBeenCalledWith('assistant', comp.initAssistant);
});

test('initAssistant enables the page and loads data when enabled, licensed, and agentic', () => {
  comp.initAssistant(agenticParams());

  expect(comp.paramsLoaded).toBe(true);
  expect(comp.assistantEnabled).toBe(true);
  expect(comp.agentic).toBe(true);
  expect(comp.$root.isLicensed).toHaveBeenCalledWith('oai');
  expect(comp.$root.stopLoading).toHaveBeenCalled();

  expect(comp.models.map(m => m.displayName)).toEqual(['Model A', 'Model B']);
  expect(comp.models.map(m => m.selector)).toEqual(['model-a@soai', 'model-b@anthropic']);
  // contextWindow prefers the large limit, falling back to the small one.
  expect(comp.models[0].contextWindow).toBe(200000);
  expect(comp.models[1].contextWindow).toBe(8000);

  expect(comp.skills.map(s => s.name)).toEqual(['hunt', 'cases']);
  expect(comp.agents.map(a => a.name)).toEqual(['Coordinator', 'Hunter']);
});

test('initAssistant shows the error banner while Onion AI is in fault', () => {
  comp.$root.assistantStatus = 'fault';

  comp.initAssistant(agenticParams());

  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.assistantStatusFault);
  comp.$root.assistantStatus = null;
});

test('initAssistant is disabled when the assistant is not enabled', () => {
  const params = agenticParams();
  params.enabled = false;

  comp.initAssistant(params);

  expect(comp.paramsLoaded).toBe(true);
  expect(comp.assistantEnabled).toBe(false);
  // No data is loaded when the page is not shown.
  expect(comp.agents).toEqual([]);
  expect(comp.skills).toEqual([]);
  expect(comp.models).toEqual([]);
});

test('initAssistant is disabled when the oai feature is not licensed', () => {
  comp.$root.isLicensed = jest.fn().mockReturnValue(false);

  comp.initAssistant(agenticParams());

  expect(comp.assistantEnabled).toBe(false);
  expect(comp.agents).toEqual([]);
});

test('initAssistant loads no data when the assistant is not in agentic mode', () => {
  const params = agenticParams();
  params.agentic = false;

  comp.initAssistant(params);

  expect(comp.paramsLoaded).toBe(true);
  expect(comp.assistantEnabled).toBe(true);
  expect(comp.agentic).toBe(false);
  expect(comp.agents).toEqual([]);
  expect(comp.skills).toEqual([]);
  expect(comp.models).toEqual([]);
});

test('anyone with assistant/read sees the page; anyone else loads nothing', () => {
  for (const permissions of [ANALYST_PERMISSIONS, AUDITOR_PERMISSIONS, SUPERUSER_PERMISSIONS]) {
    comp.$root.permissions = permissions;
    comp.agents = [];
    comp.initAssistant(agenticParams());
    expect(comp.agents.length).toBeGreaterThan(0);
  }

  comp.$root.permissions = ANALYST_PERMISSIONS.filter(p => p !== 'assistant/read');
  comp.agents = [];
  comp.initAssistant(agenticParams());
  expect(comp.paramsLoaded).toBe(true);
  expect(comp.agents).toEqual([]);

  const memoryOnly = agenticParams();
  memoryOnly.agentic = false;
  memoryOnly.memoryEnabled = true;
  const tab = comp.tab;
  comp.agents = [];
  comp.initAssistant(memoryOnly);
  expect(comp.memoryEnabled).toBe(true);
  expect(comp.tab).toBe(tab);
  expect(comp.agents).toEqual([]);
});

test('with agentic off, the page also needs a memory read permission', () => {
  const memoryOnly = agenticParams();
  memoryOnly.agentic = false;
  memoryOnly.memoryEnabled = true;

  comp.$root.permissions = ['assistant/read'];
  comp.tab = 'agents';
  comp.initAssistant(memoryOnly);
  expect(comp.tab).toBe('agents');

  comp.$root.permissions = ['assistant/read', 'memory/read_global'];
  comp.initAssistant(memoryOnly);
  expect(comp.tab).toBe('memories');
});

test('initAssistant tolerates null/empty parameters', () => {
  comp.initAssistant(null);

  expect(comp.paramsLoaded).toBe(true);
  expect(comp.assistantEnabled).toBeFalsy();
  expect(comp.agentic).toBe(false);
  expect(comp.$root.stopLoading).toHaveBeenCalled();
});

test('skill mapping keeps name and tools but drops the hidden prompt guidance', () => {
  comp.initAssistant(agenticParams());

  const hunt = comp.skills.find(s => s.name === 'hunt');
  expect(hunt.id).toBe('hunt');
  expect(hunt.tools).toEqual(['query', 'grid']);
  // AdditionalPrompt is not exposed to the browser, so it must not be mapped in.
  expect(hunt.additionalPrompt).toBeUndefined();
});

test('agentsFromParams maps agent fields and resolves the mapped selector to a display name', () => {
  comp.initAssistant(agenticParams());
  const rows = comp.agents;

  expect(rows).toHaveLength(2);
  const coordinator = rows[0];
  expect(coordinator.id).toBe('Coordinator');
  expect(coordinator.name).toBe('Coordinator');
  expect(coordinator.isOrchestrator).toBe(true);
  // id@adapter selector resolves to the model's display name; the raw selector
  // is kept alongside it.
  expect(coordinator.model).toBe('Model A');
  expect(coordinator.provider).toBe('soai');
  expect(coordinator.modelSelector).toBe('model-a@soai');
  expect(coordinator.description).toBe('Routes work');
  expect(coordinator.allowedSkills).toEqual(['hunt']);
  expect(coordinator.canDelegateTo).toEqual(['Hunter']);

  // A bare-id selector resolves too.
  expect(rows[1].model).toBe('Model B');
  expect(rows[1].modelSelector).toBe('model-b');
  expect(rows[1].provider).toBe('anthropic');
});

test('agentsFromParams shows the raw selector when it does not resolve or the model has no display name', () => {
  const params = agenticParams();
  params.availableModels = [
    { id: 'model-a', adapter: 'soai', enabled: true },
  ];
  comp.initAssistant(params);

  // model-a has no displayName: display falls back to its id@adapter selector.
  expect(comp.agents[0].model).toBe('model-a@soai');
  // model-b is not configured at all: the raw mapping value is shown as-is.
  expect(comp.agents[1].model).toBe('model-b');
});

test('agentsFromParams defaults missing fields and handles no agents', () => {
  expect(comp.agentsFromParams({})).toEqual([]);

  const rows = comp.agentsFromParams({
    availableAgents: [{ name: 'Solo' }],
  });
  expect(rows[0].model).toBe('');
  expect(rows[0].provider).toBe('');
  expect(rows[0].description).toBe('');
  expect(rows[0].allowedSkills).toEqual([]);
  expect(rows[0].canDelegateTo).toEqual([]);
  expect(rows[0].isOrchestrator).toBe(false);
});

test('setAgents keys rows by name', () => {
  comp.setAgents([{ id: 'stale', name: 'A1' }, { name: 'A2' }]);

  expect(comp.agents).toHaveLength(2);
  // A row's id is always its name, whatever the caller passed in.
  expect(comp.agents.map(a => a.id)).toEqual(['A1', 'A2']);
});

test('saveSetting stores value in localStorage with correct key', () => {
  comp.saveSetting('testSetting', 'testValue');

  expect(mockLocalStorage['settings.agentstudio.testSetting']).toBe('testValue');
});

test('saveSetting removes item when value equals default', () => {
  mockLocalStorage['settings.agentstudio.testSetting'] = 'someValue';

  comp.saveSetting('testSetting', 'defaultValue', 'defaultValue');

  expect(mockLocalStorage['settings.agentstudio.testSetting']).toBeUndefined();
});

test('saveSetting stores value when different from default', () => {
  comp.saveSetting('testSetting', 'customValue', 'defaultValue');

  expect(mockLocalStorage['settings.agentstudio.testSetting']).toBe('customValue');
});

test('saveLocalSettings saves the shared page size', () => {
  comp.saveSetting = jest.fn();
  comp.itemsPerPage = 50;

  comp.saveLocalSettings();

  expect(comp.saveSetting).toHaveBeenCalledWith('itemsPerPage', 50, 10);
});

test('loadLocalSettings loads the shared page size from localStorage', () => {
  mockLocalStorage['settings.agentstudio.itemsPerPage'] = '250';

  comp.loadLocalSettings();

  expect(comp.itemsPerPage).toBe(250);
});

test('loadLocalSettings leaves values unchanged when localStorage is empty', () => {
  comp.itemsPerPage = 1000;

  delete mockLocalStorage['settings.agentstudio.itemsPerPage'];

  comp.loadLocalSettings();

  expect(comp.itemsPerPage).toBe(1000);
});

test('initAssistant loads local settings when enabled, licensed, and agentic', () => {
  mockLocalStorage['settings.agentstudio.itemsPerPage'] = '50';

  comp.initAssistant(agenticParams());

  expect(comp.itemsPerPage).toBe(50);
});

test('system and custom rows are distinguished, with enabled state and persona', () => {
  comp.initAssistant(agenticParams());

  const [coordinator, hunter] = comp.agents;
  expect(coordinator.isSystem).toBe(true);
  expect(coordinator.enabled).toBe(true);
  expect(coordinator.persona).toBe('be brief');
  expect(hunter.isSystem).toBe(false);

  expect(comp.skills[0].isSystem).toBe(true);
  expect(comp.skills[0].persona).toBe('narrow queries');
  expect(comp.tools).toEqual(['query', 'grid', 'createCase']);
});

test('an agentic push rebuilds the rows from the updated parameters', () => {
  comp.initAssistant(agenticParams());
  expect(comp.agents.map(a => a.name)).toEqual(['Coordinator', 'Hunter']);

  // What app.js does when the push lands: merge into the cached parameters.
  const pushed = agenticParams();
  pushed.availableAgents.push({ name: 'Triage', isSystem: false, enabled: true, allowedSkills: [], canDelegateTo: [] });
  comp.$root.parameters = { assistant: pushed };

  comp.onAgenticUpdate();

  expect(comp.agents.map(a => a.name)).toEqual(['Coordinator', 'Hunter', 'Triage']);
});

test('an agentic push tolerates missing parameters', () => {
  comp.initAssistant(agenticParams());
  comp.$root.parameters = {};

  comp.onAgenticUpdate();

  expect(comp.agents).toEqual([]);
});

test('editing configuration needs both config/write and config/read', () => {
  comp.$root.permissions = ['config/write', 'config/read'];
  expect(comp.canEditConfig()).toBe(true);
  comp.$root.permissions = ['config/write'];
  expect(comp.canEditConfig()).toBe(false);
  comp.$root.permissions = ['config/read'];
  expect(comp.canEditConfig()).toBe(false);
});

test('any memory read permission shows memories', () => {
  for (const permission of ['memory/read_authored', 'memory/read_global', 'memory/read_all']) {
    comp.$root.permissions = [permission];
    expect(comp.canReadMemories()).toBe(true, permission);
  }
  comp.$root.permissions = ['assistant/read', 'memory/write_self'];
  expect(comp.canReadMemories()).toBe(false);
});

test('copyName avoids names already in use', () => {
  expect(comp.copyName('A', ['A'])).toBe('A (copy)');
  expect(comp.copyName('A', ['A', 'A (copy)'])).toBe('A (copy) 2');
  expect(comp.copyName('A', ['A', 'A (copy)', 'A (copy) 2'])).toBe('A (copy) 3');
});

test('the options dialog loads the limits from the client parameters', () => {
  const params = agenticParams();
  params.maxDelegationDepth = 3;
  params.maxSubSessionTokens = 5000;
  comp.initAssistant(params);

  comp.showOptions();

  // Reading them from params avoids a full config fetch just to show two numbers.
  expect(comp.maxDelegationDepth).toBe(3);
  expect(comp.maxSubSessionTokens).toBe(5000);
  expect(comp.optionsDirty()).toBe(false);
});

test('options save writes only the limits that changed', async () => {
  const params = agenticParams();
  params.maxDelegationDepth = 3;
  params.maxSubSessionTokens = 5000;
  comp.initAssistant(params);
  const put = mockPapi('put', {});

  comp.showOptions();
  comp.maxDelegationDepth = 5;
  expect(comp.optionsDirty()).toBe(true);

  await comp.persistOptions();

  expect(put).toHaveBeenCalledTimes(1);
  expect(put.mock.calls[0][0]).toBe('config/');
  expect(put.mock.calls[0][1].id).toBe('soc.config.server.modules.assistant.maxDelegationDepth');
  expect(put.mock.calls[0][1].value).toBe('5');
  expect(comp.showOptionsDialog).toBe(false);
  expect(comp.optionsDirty()).toBe(false);
});

test('options save writes the automation settings that changed', async () => {
  const params = agenticParams();
  params.automationTickIntervalSeconds = 60;
  params.alertTriageEpoch = '2026-09-24T00:00:00Z';
  params.automationTurnTimeoutSeconds = 300;
  comp.initAssistant(params);
  const put = mockPapi('put', {});

  comp.showOptions();
  expect(comp.automationTickSeconds).toBe(60);
  expect(comp.alertTriageEpoch).toBe('2026-09-24T00:00:00Z');
  expect(comp.automationTurnTimeoutSeconds).toBe(300);
  expect(comp.optionsDirty()).toBe(false);

  comp.automationTickSeconds = 30;
  comp.alertTriageEpoch = '2026-01-01T00:00:00Z';
  comp.automationTurnTimeoutSeconds = 0;
  await comp.persistOptions();

  expect(put.mock.calls.map(call => [call[1].id, call[1].value])).toEqual([
    ['soc.config.server.modules.assistant.automationSettings.tickIntervalSeconds', '30'],
    ['soc.config.server.modules.assistant.automationSettings.alertTriageEpoch', '2026-01-01T00:00:00Z'],
    ['soc.config.server.modules.assistant.automationSettings.turnTimeoutSeconds', '0'],
  ]);
  expect(comp.optionsDirty()).toBe(false);
});

const passes = (rules, value) => rules.every(rule => rule(value) === true);

test('the option rules accept only their ranges', () => {
  const { nonNegative, positive, fraction } = comp.optionRules;

  for (const value of [0, 5, '3']) expect(passes(nonNegative, value)).toBe(true);
  for (const value of [-1, 1.5, '']) expect(passes(nonNegative, value)).toBe(false);

  for (const value of [1, 60]) expect(passes(positive, value)).toBe(true);
  for (const value of [0, -5, 1.5, '']) expect(passes(positive, value)).toBe(false);

  for (const value of [0, 0.5, 1]) expect(passes(fraction, value)).toBe(true);
  for (const value of [-0.1, 1.5, '']) expect(passes(fraction, value)).toBe(false);
});

test('the alert triage start must be a UTC timestamp or blank', () => {
  for (const epoch of ['2026-09-24T00:00:00Z', '2026-09-24T00:00:00.5Z', '']) {
    expect(comp.alertTriageEpochRule(epoch)).toBe(true);
  }
  for (const epoch of ['yesterday', '2026-09-24', '2026-09-24T00:00:00-06:00']) {
    expect(comp.alertTriageEpochRule(epoch)).toBe(comp.i18n.agentStudioAlertTriageEpochInvalid);
  }
});

test('a failed options save keeps the dialog open', async () => {
  comp.initAssistant(agenticParams());
  mockPapi('put', null, new Error('nope'));

  comp.showOptions();
  comp.maxDelegationDepth = 9;
  await comp.persistOptions();

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.showOptionsDialog).toBe(true);
});

test('a push does not overwrite limits being edited in the open dialog', () => {
  const params = agenticParams();
  params.maxDelegationDepth = 3;
  comp.initAssistant(params);

  comp.showOptions();
  comp.maxDelegationDepth = 7;

  const pushed = agenticParams();
  pushed.maxDelegationDepth = 4;
  comp.$root.parameters = { assistant: pushed };
  comp.onAgenticUpdate();

  // The admin's in-progress edit survives; the baseline still tracks the server.
  expect(comp.maxDelegationDepth).toBe(7);
  expect(comp.savedMaxDelegationDepth).toBe(4);
});

test('options save writes both limits when both changed', async () => {
  comp.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.showOptions();
  comp.maxDelegationDepth = 2;
  comp.maxSubSessionTokens = 1000;
  await comp.persistOptions();

  expect(put).toHaveBeenCalledTimes(2);
  expect(put.mock.calls.map(c => c[1].id)).toEqual([
    'soc.config.server.modules.assistant.maxDelegationDepth',
    'soc.config.server.modules.assistant.maxSubSessionTokens',
  ]);
  expect(put.mock.calls.map(c => c[1].value)).toEqual(['2', '1000']);
});

const memoryParams = () => Object.assign(agenticParams(), { memoryEnabled: true });

test('the memory tab is hidden unless the server has memory enabled', () => {
  comp.initAssistant(agenticParams());
  expect(comp.memoryEnabled).toBe(false);

  comp.initAssistant(memoryParams());
  expect(comp.memoryEnabled).toBe(true);
});

test('a non-agentic deployment with memory enabled still opens the page, on the memory tab', () => {
  const params = memoryParams();
  params.agentic = false;

  comp.initAssistant(params);

  expect(comp.assistantEnabled).toBe(true);
  expect(comp.agentic).toBe(false);
  expect(comp.memoryEnabled).toBe(true);
  expect(comp.tab).toBe('memories');
});

test('an agentic deployment still opens on the agents tab', () => {
  comp.initAssistant(memoryParams());

  expect(comp.tab).toBe('agents');
});

test('a deployment with neither agentic nor memory loads nothing', () => {
  const params = agenticParams();
  params.agentic = false;

  comp.initAssistant(params);

  expect(comp.agents).toEqual([]);
  expect(comp.skills).toEqual([]);
  expect(comp.memoryEnabled).toBe(false);
});

test('the options dialog loads the memory tunables from the client parameters', () => {
  const params = memoryParams();
  params.memoryParams = {
    useMemory: true,
    useMemoryScanner: false,
    scanIntervalSeconds: 60,
    memoryProximityThreshold: 0.8,
    messageProximityThreshold: 0.5,
    maxUserMemoriesToInclude: 5,
    maxGlobalMemoriesToInclude: 5,
    maxUserMemoriesToReconcile: 20,
    maxGlobalMemoriesToReconcile: 20,
    memoryExtractBatchSize: 5,
    maxMemoryRetries: 2,
  };

  comp.initAssistant(params);
  comp.showOptions();

  expect(comp.memoryOptions.useMemory).toBe(true);
  expect(comp.memoryOptions.scanIntervalSeconds).toBe(60);
  expect(comp.memoryOptions.memoryExtractBatchSize).toBe(5);
  expect(comp.memoryOptions.maxMemoryRetries).toBe(2);
  expect(comp.optionsDirty()).toBe(false);
});

test('only the changed memory tunables are written', async () => {
  const put = mockPapi('put', {});
  const params = memoryParams();
  params.memoryParams = { useMemory: false, scanIntervalSeconds: 300, maxUserMemoriesToInclude: 5, maxMemoryRetries: 2 };

  comp.initAssistant(params);
  comp.showOptions();
  comp.memoryOptions.useMemory = true;
  comp.memoryOptions.scanIntervalSeconds = 60;
  comp.memoryOptions.maxMemoryRetries = 4;

  expect(comp.optionsDirty()).toBe(true);

  await comp.persistOptions();

  const written = put.mock.calls.map(c => [c[1].id, c[1].value]);
  expect(written).toEqual([
    ['soc.config.server.modules.assistant.useMemory', 'true'],
    ['soc.config.server.modules.assistant.memoryScanIntervalSeconds', '60'],
    ['soc.config.server.modules.assistant.maxMemoryRetries', '4'],
  ]);
  expect(comp.showOptionsDialog).toBe(false);
  expect(comp.optionsDirty()).toBe(false);
});

test('a push does not overwrite memory tunables being edited in the open dialog', () => {
  const params = memoryParams();
  params.memoryParams = { scanIntervalSeconds: 300 };

  comp.initAssistant(params);
  comp.showOptions();
  comp.memoryOptions.scanIntervalSeconds = 60;

  const pushed = memoryParams();
  pushed.memoryParams = { scanIntervalSeconds: 900 };
  comp.$root.parameters = { assistant: pushed };
  comp.onAgenticUpdate();

  expect(comp.memoryOptions.scanIntervalSeconds).toBe(60, 'the draft survives the push');
  expect(comp.savedMemoryOptions.scanIntervalSeconds).toBe(900);
});

test('a failed memory options save keeps the dialog open', async () => {
  mockPapi('put', null, new Error('nope'));
  const params = memoryParams();
  params.memoryParams = { useMemory: false };

  comp.initAssistant(params);
  comp.showOptions();
  comp.memoryOptions.useMemory = true;

  await comp.persistOptions();

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.showOptionsDialog).toBe(true);
});

// Turning memory off must not hide the switches that turn it back on.
test('memory tunables are still editable after memory has been disabled', async () => {
  const put = mockPapi('put', {});
  const params = memoryParams();
  params.memoryEnabled = false;
  params.memoryParams = { useMemory: false, useMemoryScanner: false };

  comp.initAssistant(params);
  expect(comp.memoryEnabled).toBe(false);

  comp.showOptions();
  expect(comp.memoryOptions.useMemory).toBe(false);

  comp.memoryOptions.useMemory = true;
  await comp.persistOptions();

  expect(put.mock.calls[0][1]).toMatchObject({
    id: 'soc.config.server.modules.assistant.useMemory',
    value: 'true',
  });
});

test('turning the scanner on asks about historical conversations', () => {
  comp.onChangeUseMemoryScanner(true);
  expect(comp.scanHistoricalDialog).toBe(true);
});

test('turning the scanner off asks nothing', () => {
  comp.onChangeUseMemoryScanner(false);
  expect(comp.scanHistoricalDialog).toBe(false);
});

test('cancelling the scan history dialog reverts the scanner switch', () => {
  comp.memoryOptions.useMemoryScanner = true;
  comp.scanHistoricalDialog = true;

  comp.cancelScanHistorical();

  expect(comp.scanHistoricalDialog).toBe(false);
  expect(comp.memoryOptions.useMemoryScanner).toBe(false);
});

test('answering yes to scan history clears the cutoff', () => {
  comp.memoryOptions.dontScanBefore = '2026-01-01T00:00:00.000Z';
  comp.scanHistoricalDialog = true;

  comp.saveScanHistorical(true);

  expect(comp.scanHistoricalDialog).toBe(false);
  expect(comp.memoryOptions.dontScanBefore).toBe('');
});

test('answering no to scan history stamps the current timestamp', () => {
  jest.useFakeTimers().setSystemTime(new Date('2026-01-05T12:00:00.000Z'));
  comp.scanHistoricalDialog = true;

  comp.saveScanHistorical(false);
  jest.useRealTimers();

  expect(comp.scanHistoricalDialog).toBe(false);
  expect(comp.memoryOptions.dontScanBefore).toBe('2026-01-05T12:00:00.000Z');
});

test('the scan history cutoff is written with the scanner setting', async () => {
  const put = mockPapi('put', {});
  const params = memoryParams();
  params.memoryParams = { useMemoryScanner: false, dontScanBefore: '' };

  comp.initAssistant(params);
  comp.showOptions();
  comp.memoryOptions.useMemoryScanner = true;
  comp.onChangeUseMemoryScanner(true);
  jest.useFakeTimers().setSystemTime(new Date('2026-01-05T12:00:00.000Z'));
  comp.saveScanHistorical(false);
  jest.useRealTimers();

  await comp.persistOptions();

  const written = put.mock.calls.map(c => [c[1].id, c[1].value]);
  expect(written).toEqual(expect.arrayContaining([
    ['soc.config.server.modules.assistant.useMemoryScanner', 'true'],
    ['soc.config.server.modules.assistant.dontScanBefore', '2026-01-05T12:00:00.000Z'],
  ]));
});

const memoryModelParams = () => {
  const params = memoryParams();
  params.availableAdapters = [
    { name: 'soai', protocol: 'securityonion_ai_cloud', supportsEmbeddings: true },
    { name: 'anthropic', protocol: 'openai_chat', supportsEmbeddings: false },
  ];
  params.memoryParams = {
    memoryModel: 'model-a@soai',
    embedModel: 'model-a@soai',
    reconcileModel: 'model-a@soai',
  };
  return params;
};

test('the embedding model list is limited to adapters that support embeddings', () => {
  comp.initAssistant(memoryModelParams());

  expect(comp.modelItems().map(i => i.value)).toEqual(['model-a@soai', 'model-b@anthropic']);
  expect(comp.embedModelItems().map(i => i.value)).toEqual(['model-a@soai']);
});

test('a memory role whose model is missing is flagged instead of failing silently', () => {
  const params = memoryModelParams();
  params.memoryParams.embedModel = 'gone@soai';

  comp.initAssistant(params);
  comp.showOptions();

  expect(comp.memoryRoleResolves('memoryModel')).toBe(true);
  expect(comp.memoryRoleResolves('embedModel')).toBe(false);
  expect(comp.memoryRoleHint('embedModel', 'help')).toBe(comp.i18n.agentStudioMemoryRoleDisabled);
  expect(comp.memoryRoleHint('memoryModel', 'help')).toBe('help');
  expect(comp.memoryRoleColor('embedModel')).toBe('error');
  expect(comp.memoryRoleColor('memoryModel')).toBeUndefined();
});

test('an unset memory model reads as disabled', () => {
  const params = memoryModelParams();
  params.memoryParams.reconcileModel = '';

  comp.initAssistant(params);
  comp.showOptions();

  expect(comp.memoryRoleResolves('reconcileModel')).toBe(false);
});

test('changing a memory model writes its setting', async () => {
  const put = mockPapi('put', {});

  comp.initAssistant(memoryModelParams());
  comp.showOptions();
  comp.memoryOptions.embedModel = 'model-b@anthropic';

  await comp.persistOptions();

  expect(lastSavedRow(put).row).toMatchObject({
    id: 'soc.config.server.modules.assistant.embedModel',
    value: 'model-b@anthropic',
  });
});

test('the persona popup edits the same draft the options dialog saves', async () => {
  const put = mockPapi('put', {});
  const params = memoryModelParams();
  params.memoryParams.memoryPersona = '';

  comp.initAssistant(params);
  comp.showOptions();

  expect(comp.showPersonaDialog).toBe(false);
  expect(comp.memoryPersonaDirty()).toBe(false);

  comp.showPersonaDialog = true;
  comp.memoryOptions.memoryPersona = 'never record IP addresses';
  comp.showPersonaDialog = false;

  expect(comp.memoryPersonaDirty()).toBe(true);
  expect(comp.optionsDirty()).toBe(true, 'a persona edit makes the options dialog dirty');

  await comp.persistOptions();

  expect(lastSavedRow(put).row).toMatchObject({
    id: 'soc.config.server.modules.assistant.memoryPersona',
    value: 'never record IP addresses',
  });
});

test('cancelling the options dialog discards a persona edit', () => {
  const params = memoryModelParams();
  params.memoryParams.reconcilePersona = 'original';

  comp.initAssistant(params);
  comp.showOptions();
  comp.memoryOptions.reconcilePersona = 'edited';

  // Cancel does not persist; reopening reloads from the last known server value.
  comp.showOptions();

  expect(comp.memoryOptions.reconcilePersona).toBe('original');
  expect(comp.optionsDirty()).toBe(false);
});

// The marker tracks unsaved edits, not whether a persona has content, so a saved
// persona must not leave the button marked.
test('an existing persona is not marked until it is edited', () => {
  const params = memoryModelParams();
  params.memoryParams.memoryPersona = '';
  params.memoryParams.reconcilePersona = 'prefer the older wording';

  comp.initAssistant(params);
  comp.showOptions();

  expect(comp.memoryPersonaDirty()).toBe(false);

  comp.memoryOptions.reconcilePersona = 'prefer the newer wording';
  expect(comp.memoryPersonaDirty()).toBe(true);

  comp.memoryOptions.reconcilePersona = 'prefer the older wording';
  expect(comp.memoryPersonaDirty()).toBe(false, 'reverting the edit clears the marker');
});

test('clearing a persona counts as a pending change', () => {
  const params = memoryModelParams();
  params.memoryParams.memoryPersona = 'be terse';

  comp.initAssistant(params);
  comp.showOptions();
  comp.memoryOptions.memoryPersona = '';

  expect(comp.memoryPersonaDirty()).toBe(true);
});

test('the marker clears once the personas are saved', async () => {
  mockPapi('put', {});
  const params = memoryModelParams();
  params.memoryParams.memoryPersona = '';

  comp.initAssistant(params);
  comp.showOptions();
  comp.memoryOptions.memoryPersona = 'be terse';

  await comp.persistOptions();

  expect(comp.memoryPersonaDirty()).toBe(false);
});

test('the memory model dropdowns group models under their adapter', () => {
  comp.initAssistant(memoryModelParams());

  const grouped = comp.groupModelItems(comp.modelItems());

  expect(grouped.map(i => i.header || i.value)).toEqual([
    'anthropic', 'model-b@anthropic',
    'soai', 'model-a@soai',
  ]);
});

test('the embed dropdown groups only the embedding-capable models', () => {
  comp.initAssistant(memoryModelParams());

  const grouped = comp.groupModelItems(comp.embedModelItems());

  expect(grouped.map(i => i.header || i.value)).toEqual(['soai', 'model-a@soai']);
});

test('memories awaiting re-embedding are surfaced and update on a push', () => {
  const params = memoryModelParams();
  params.memoryParams.staleMemoryCount = 340;

  comp.initAssistant(params);
  expect(comp.staleMemoryCount).toBe(340);

  // The server pushes progress as the pass runs.
  const pushed = memoryModelParams();
  pushed.memoryParams.staleMemoryCount = 120;
  comp.$root.parameters = { assistant: pushed };
  comp.onAgenticUpdate();

  expect(comp.staleMemoryCount).toBe(120);
});

test('no stale count means nothing to warn about', () => {
  comp.initAssistant(memoryModelParams());

  expect(comp.staleMemoryCount).toBe(0);
});

test('a link without a tab leaves the page where it was', () => {
  comp.agentic = true;
  comp.$route.query = {};
  comp.tab = 'agents';

  comp.applyRouteQuery();

  expect(comp.tab).toBe('agents');
});

test('a tab in the link applies only when the user can see that tab', () => {
  comp.agentic = true;

  comp.$route.query = { tab: 'automations' };
  comp.tab = 'agents';
  comp.$root.permissions = ['assistant/read'];
  comp.applyRouteQuery();
  expect(comp.tab).toBe('agents');
  comp.$root.permissions = ['assistant/read', 'automations/read'];
  comp.applyRouteQuery();
  expect(comp.tab).toBe('automations');

  comp.$route.query = { tab: 'memories' };
  comp.tab = 'agents';
  comp.$root.permissions = ['assistant/read'];
  comp.applyRouteQuery();
  expect(comp.tab).toBe('agents');
  comp.$root.permissions = ['assistant/read', 'memory/read_authored'];
  comp.applyRouteQuery();
  expect(comp.tab).toBe('memories');
});

test('custom automations are hidden behind the read-only flag', () => {
  expect(comp.automationsReadOnly).toBe(true);
});

test('performDelete with nothing pending is a no-op', async () => {
  const remove = jest.fn();
  comp.confirmDelete('agent', { name: 'Hunter' }, remove);
  comp.cancelDelete();

  await comp.performDelete();

  expect(remove).not.toHaveBeenCalled();
});

test('the Memories header controls show only while the Memories tab is rendered', () => {
  const tmpl = require('fs').readFileSync(require('path').resolve(__dirname, '../../pages/agentstudio.html'), 'utf8');
  const tabCondition = "memoryEnabled && canReadMemories()";

  // A push can turn memory off while the tab stays selected, unmounting the component.
  expect(tmpl).toContain(`<v-tabs-window-item v-if="${tabCondition}" value="memories">`);
  expect(tmpl).toContain(`<v-toolbar v-if="tab === 'memories' && ${tabCondition}"`);
  expect(tmpl).toContain(`v-else-if="tab === 'memories' && ${tabCondition} && (`);
});

test('every tab is a component the header drives', () => {
  const tmpl = require('fs').readFileSync(require('path').resolve(__dirname, '../../pages/agentstudio.html'), 'utf8');

  expect(comp.provide().agentStudioCtx).toBe(comp);
  expect(tmpl).toContain('<agentstudio-agents ref="agents"></agentstudio-agents>');
  expect(tmpl).toContain('@click.stop="$refs.agents.showAddAgent()"');
  expect(tmpl).toContain('<agentstudio-skills ref="skills"></agentstudio-skills>');
  expect(tmpl).toContain('@click.stop="$refs.skills.showAddSkill()"');
  expect(tmpl).toContain('<agentstudio-automations ref="automations"></agentstudio-automations>');
  expect(tmpl).toContain('@click.stop="$refs.automations.showAddAutomation()"');
  expect(tmpl).toContain('<agentstudio-memories ref="memories"></agentstudio-memories>');
  expect(tmpl).toContain('@click.stop="$refs.memories.showAddMemory()"');
  // Scope applies on change; search on enter, clear or the search button.
  expect(tmpl.match(/\$refs\.memories\.onMemoryFilterChanged\(\)/g)).toHaveLength(4);
  expect(tmpl).not.toMatch(/[^.]onMemoryFilterChanged\(\)/);
});
