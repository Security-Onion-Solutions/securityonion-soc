// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('../test_common.js');
require('../routes/assistant.js');
require('../routes/agentstudio.js');
require('./agentstudio-agents.js');

let page;
let comp;
let originalConsole;

const tmpl = require('fs').readFileSync(require('path').resolve(__dirname, '../../pages/agentstudio-agents.html'), 'utf8');

const agenticParams = () => ({
  enabled: true,
  agentic: true,
  availableModels: [
    { id: 'model-a', displayName: 'Model A', adapter: 'soai', enabled: true },
    { id: 'model-b', displayName: 'Model B', adapter: 'anthropic', enabled: true },
  ],
  availableSkills: [
    { name: 'hunt', tools: ['query', 'grid'], isSystem: true, enabled: true, personaAddendum: 'narrow queries' },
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

  page = getComponent('agentstudio');
  comp = getComponent('agentstudio-agents');
  comp.ctx = page;
  page.$refs = { agents: comp };
  resetPapi();

  comp.$root.isLicensed = jest.fn().mockReturnValue(true);
  comp.$root.user = { id: 'admin-1', roles: ['superuser'] };
  comp.$root.permissions = ['assistant/read', 'config/read', 'config/write'];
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

test('expanding an agent opens its identity sub-tab, and keeps the sub-tab it was left on', () => {
  page.initAssistant(agenticParams());
  const toggleExpand = jest.fn();

  comp.onToggleAgent(page.agents[1], toggleExpand, {});
  expect(comp.agentTabs['Hunter']).toBe('identity');

  comp.agentTabs['Hunter'] = 'persona';
  comp.expandedAgents = ['Hunter'];
  comp.onToggleAgent(page.agents[1], toggleExpand, {});
  comp.expandedAgents = [];
  comp.onToggleAgent(page.agents[1], toggleExpand, {});
  expect(comp.agentTabs['Hunter']).toBe('persona');
});

test('roleLabel returns the orchestrator or specialist label', () => {
  expect(comp.roleLabel({ isOrchestrator: true })).toBe(comp.i18n.agentStudioOrchestrator);
  expect(comp.roleLabel({ isOrchestrator: false })).toBe(comp.i18n.agentStudioSpecialist);
});

test('agentNames returns the names of the loaded agents', () => {
  page.initAssistant(agenticParams());

  // The test harness flattens computed properties into plain functions.
  expect(comp.agentNames()).toEqual(['Coordinator', 'Hunter']);
  expect(comp.skillNames()).toEqual(['hunt', 'cases']);
});

test('the agent sort persists under the Agent Studio keys', () => {
  page.saveSetting = jest.fn();
  comp.sortByAgents = [{ key: 'role', order: 'desc' }];

  comp.saveLocalSettings();

  expect(page.saveSetting).toHaveBeenCalledWith('sortByAgents', 'role', 'name');
  expect(page.saveSetting).toHaveBeenCalledWith('sortDescAgents', 'desc', 'asc');
});

test('loadLocalSettings restores the agent sort, and leaves it alone when nothing is stored', () => {
  comp.sortByAgents = [{ key: 'model', order: 'desc' }];
  comp.loadLocalSettings();
  expect(comp.sortByAgents).toEqual([{ key: 'model', order: 'desc' }]);

  global.localStorage['settings.agentstudio.sortByAgents'] = 'role';
  global.localStorage['settings.agentstudio.sortDescAgents'] = 'asc';
  comp.loadLocalSettings();
  expect(comp.sortByAgents).toEqual([{ key: 'role', order: 'asc' }]);
});

test('a system agent persists only the fields an admin may change', () => {
  page.initAssistant(agenticParams());

  const payload = comp.agentPayload(page.agents[0]);

  // Name, role, description and skills come from the built-in definition, so
  // writing them back could overwrite a later release's improvements.
  expect(payload).toEqual({
    name: 'Coordinator',
    enabled: true,
    model: 'model-a@soai',
    canDelegateTo: ['Hunter'],
    persona: 'be brief',
    maxConcurrentInstances: 1,
  });
});

test('a custom agent persists every field', () => {
  page.initAssistant(agenticParams());

  expect(comp.agentPayload(page.agents[1])).toEqual({
    name: 'Hunter',
    enabled: true,
    isOrchestrator: false,
    model: 'model-b',
    allowedSkills: ['hunt', 'cases'],
    canDelegateTo: [],
    description: 'Hunts',
    persona: '',
    maxConcurrentInstances: 2,
  });
});

test('saving an agent sends only that agent, without re-fetching info', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.expandedAgents = ['Hunter'];
  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1], { description: 'Hunts harder' });
  await comp.saveAgent(page.agents[1]);

  const saved = savedRow(put);
  // One row per request: the server merges it, so a stale list cannot be replayed.
  expect(saved.url).toBe('assistant/agents/Hunter');
  expect(saved.row.name).toBe('Hunter');
  expect(saved.row.description).toBe('Hunts harder');
  // Rows are refreshed by the server's websocket push, not by re-fetching /info.
  expect(comp.$root.papi.get).toBeUndefined();
  expect(comp.expandedAgents).toEqual([]);
  expect(comp.agentDrafts['Hunter']).toBeUndefined();
});

test('a failed save leaves the row expanded and its draft intact', async () => {
  page.initAssistant(agenticParams());
  mockPapi('put', null, new Error('nope'));

  comp.expandedAgents = ['Hunter'];
  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1], { description: 'Hunts harder' });
  await comp.saveAgent(page.agents[1]);

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.expandedAgents).toEqual(['Hunter']);
  expect(comp.agentDrafts['Hunter'].description).toBe('Hunts harder');
  // The table still shows the committed value.
  expect(page.agents[1].description).toBe('Hunts');
});

test('a name conflict from the server shows the duplicate name message', async () => {
  page.initAssistant(agenticParams());
  mockPapi('put', null, Object.assign(new Error('conflict'), { response: { status: 409 } }));

  comp.expandedAgents = ['Hunter'];
  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1]);
  await comp.saveAgent(page.agents[1]);

  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.agentStudioDuplicateName);
});

test('toggling enabled sends just that row', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  await comp.toggleAgentEnabled(page.agents[1]);

  expect(put).toHaveBeenCalledTimes(1);
  const saved = savedRow(put);
  expect(saved.url).toBe('assistant/agents/Hunter');
  expect(saved.row.enabled).toBe(false);
});

test('the last enabled orchestrator cannot be disabled', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  await comp.toggleAgentEnabled(page.agents[0]);

  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.agentStudioLastOrchestrator);
  expect(put).not.toHaveBeenCalled();
});

test('an orchestrator can be disabled while another stays enabled', async () => {
  const params = agenticParams();
  params.availableAgents[1].isOrchestrator = true;
  page.initAssistant(params);
  const put = mockPapi('put', {});

  expect(comp.canDisableAgent(page.agents[0])).toBe(true);
  await comp.toggleAgentEnabled(page.agents[0]);

  expect(savedRow(put).row.enabled).toBe(false);
});

test('duplicating a custom agent appends an editable copy with a free name', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  await comp.duplicateAgent(page.agents[1]);

  const saved = savedRow(put);
  expect(saved.url).toBe('assistant/agents/Hunter%20(copy)');
  expect(saved.row.name).toBe('Hunter (copy)');
  // A copy is always custom, so every field is written and editable.
  expect(saved.row.allowedSkills).toEqual(['hunt', 'cases']);
  expect(saved.row.description).toBe('Hunts');
});

test('toggling enabled preserves maxConcurrentInstances', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  // A toggle that dropped it would silently reset the agent's limit.
  await comp.toggleAgentEnabled(page.agents[1]);

  expect(savedRow(put).row.maxConcurrentInstances).toBe(2);
});

test('a duplicated agent carries its concurrency limit', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  await comp.duplicateAgent(page.agents[1]);

  expect(savedRow(put).row.maxConcurrentInstances).toBe(2);
});

test('deleting is refused for system rows and calls the delete endpoint for custom ones', async () => {
  page.initAssistant(agenticParams());
  const del = mockPapi('delete', {});

  await comp.removeAgent(page.agents[0]);
  expect(del).not.toHaveBeenCalled();

  await comp.removeAgent(page.agents[1]);
  expect(del).toHaveBeenCalledWith('assistant/agents/Hunter');
  expect(page.agents.map(a => a.name)).toEqual(['Coordinator']);
});

test('deleting an agent drops it from other rows and open editors', async () => {
  page.initAssistant(agenticParams());
  mockPapi('delete', {});
  const coordinator = page.agents[0];
  comp.agentDrafts[coordinator.id] = JSON.parse(JSON.stringify(coordinator));

  await comp.removeAgent(page.agents[1]);

  expect(page.agents[0].canDelegateTo).toEqual([]);
  expect(comp.agentDrafts[coordinator.id].canDelegateTo).toEqual([]);
});

test('a failed agent delete leaves the rows and open editors as they were', async () => {
  page.initAssistant(agenticParams());
  mockPapi('delete', null, new Error('nope'));
  const coordinator = page.agents[0];
  comp.agentDrafts[coordinator.id] = JSON.parse(JSON.stringify(coordinator));

  await comp.removeAgent(page.agents[1]);

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(page.agents.map(a => a.name)).toEqual(['Coordinator', 'Hunter']);
  expect(page.agents[0].canDelegateTo).toEqual(['Hunter']);
  expect(comp.agentDrafts[coordinator.id].canDelegateTo).toEqual(['Hunter']);
});

test('creating an agent rejects a blank or duplicate name', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.newAgent = { name: '   ' };
  await comp.saveNewAgent();
  expect(put).not.toHaveBeenCalled();

  comp.newAgent = { name: 'hunter' };
  await comp.saveNewAgent();
  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.agentStudioDuplicateName);
  expect(put).not.toHaveBeenCalled();
});

test('creating an agent appends it and closes the dialog', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.showAddAgent();
  expect(comp.newAgent.modelSelector).toBe('model-a@soai');
  comp.newAgent.name = 'Triage';
  await comp.saveNewAgent();

  expect(savedRow(put).url).toBe('assistant/agents/Triage');
  expect(page.agents.map(a => a.name)).toEqual(['Coordinator', 'Hunter', 'Triage']);
  expect(comp.createAgentDialog).toBe(false);
});

test('expanding snapshots a draft and collapsing discards it', () => {
  page.initAssistant(agenticParams());
  const toggleExpand = jest.fn();

  comp.onToggleAgent(page.agents[1], toggleExpand, {});
  expect(comp.agentDrafts['Hunter']).not.toBe(page.agents[1]);
  expect(comp.agentDrafts['Hunter'].name).toBe('Hunter');

  comp.agentDrafts['Hunter'].description = 'edited';
  expect(comp.agentDirty(page.agents[1])).toBe(true);
  // The table is untouched until a save succeeds.
  expect(page.agents[1].description).toBe('Hunts');

  comp.expandedAgents = ['Hunter'];
  comp.onToggleAgent(page.agents[1], toggleExpand, {});
  expect(comp.agentDrafts['Hunter']).toBeUndefined();
});

test('agentDirty is false without an edit', () => {
  page.initAssistant(agenticParams());

  expect(comp.agentDirty(page.agents[0])).toBe(false);
  comp.agentDrafts['Coordinator'] = JSON.parse(JSON.stringify(page.agents[0]));
  expect(comp.agentDirty(page.agents[0])).toBe(false);
});

test('delegateChoices excludes the agent itself', () => {
  page.initAssistant(agenticParams());

  expect(comp.delegateChoices(page.agents[0])).toEqual(['Hunter']);
});

test('providerFor resolves the adapter of a selector', () => {
  page.initAssistant(agenticParams());

  expect(comp.providerFor('model-a@soai')).toBe('soai');
  expect(comp.providerFor('nope')).toBe('');
});

test('toggling enabled updates the row immediately, without waiting for the push', async () => {
  page.initAssistant(agenticParams());
  mockPapi('put', {});

  await comp.toggleAgentEnabled(page.agents[1]);

  // The switch is bound to the row, so the row must change on save, not on the push.
  expect(page.agents.find(a => a.name === 'Hunter').enabled).toBe(false);
  expect(page.agents.find(a => a.name === 'Coordinator').enabled).toBe(true);
});

test('a failed toggle leaves the row untouched', async () => {
  page.initAssistant(agenticParams());
  mockPapi('put', null, new Error('nope'));

  await comp.toggleAgentEnabled(page.agents[1]);

  expect(page.agents.find(a => a.name === 'Hunter').enabled).toBe(true);
});

test('saving, duplicating and deleting all show up in the table right away', async () => {
  page.initAssistant(agenticParams());
  mockPapi('put', {});

  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1], { description: 'Hunts harder' });
  await comp.saveAgent(page.agents[1]);
  expect(page.agents.find(a => a.name === 'Hunter').description).toBe('Hunts harder');

  mockPapi('put', {});
  await comp.duplicateAgent(page.agents[1]);
  expect(page.agents.map(a => a.name)).toContain('Hunter (copy)');

  mockPapi('delete', {});
  await comp.removeAgent(page.agents.find(a => a.name === 'Hunter (copy)'));
  expect(page.agents.map(a => a.name)).not.toContain('Hunter (copy)');
});

test('renaming a custom agent addresses the row by its stored name', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1], { name: 'Tracker' });
  await comp.saveAgent(page.agents[1]);

  // URL identifies the stored row; the body carries the new name, so the server
  // replaces it in place instead of leaving an orphan behind.
  const saved = savedRow(put);
  expect(saved.url).toBe('assistant/agents/Hunter');
  expect(saved.row.name).toBe('Tracker');
});

test('writes show the standard page loading overlay', async () => {
  page.initAssistant(agenticParams());
  comp.$root.startLoading.mockClear();
  comp.$root.stopLoading.mockClear();
  mockPapi('put', {});

  await comp.toggleAgentEnabled(page.agents[1]);

  expect(comp.$root.startLoading).toHaveBeenCalledTimes(1);
  expect(comp.$root.stopLoading).toHaveBeenCalledTimes(1);
});

test('the loading overlay is cleared when a write fails', async () => {
  page.initAssistant(agenticParams());
  comp.$root.stopLoading.mockClear();
  mockPapi('put', null, new Error('nope'));

  await comp.toggleAgentEnabled(page.agents[1]);

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.$root.stopLoading).toHaveBeenCalledTimes(1);
});

test('changing a model updates the table immediately, not just the dropdown', async () => {
  page.initAssistant(agenticParams());
  mockPapi('put', {});
  expect(page.agents[1].model).toBe('Model B');

  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1], { modelSelector: 'model-a@soai' });
  await comp.saveAgent(page.agents[1]);

  // The Model column shows the resolved display name, so it has to be re-derived
  // from the selector rather than carried over from the old row.
  expect(page.agents[1].modelSelector).toBe('model-a@soai');
  expect(page.agents[1].model).toBe('Model A');
  expect(page.agents[1].provider).toBe('soai');
});

test('renaming onto another row is refused before any request', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1], { name: 'Coordinator' });
  await comp.saveAgent(page.agents[1]);

  // The server refuses it too; catching it here avoids a pointless 409.
  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.agentStudioDuplicateName);
  expect(put).not.toHaveBeenCalled();
  expect(page.agents[1].name).toBe('Hunter');
});

test('renaming to an unused name is allowed', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1], { name: 'Tracker' });
  await comp.saveAgent(page.agents[1]);

  expect(put).toHaveBeenCalled();
  expect(savedRow(put).row.name).toBe('Tracker');
});

test('a save that does not rename is unaffected by the name check', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1], { persona: 'edited' });
  await comp.saveAgent(page.agents[1]);

  expect(put).toHaveBeenCalled();
  expect(comp.$root.showError).not.toHaveBeenCalled();
});

test('a renamed row is addressed by its new name on the next write', async () => {
  page.initAssistant(agenticParams());
  mockPapi('put', {});

  comp.agentDrafts['Hunter'] = Object.assign({}, page.agents[1], { name: 'Tracker' });
  await comp.saveAgent(page.agents[1]);

  // The row's id is its stored name; keeping the old one made the next write look
  // like a second rename and the server answered 409.
  const renamed = page.agents.find(a => a.name === 'Tracker');
  expect(renamed.id).toBe('Tracker');

  const put = mockPapi('put', {});
  await comp.toggleAgentEnabled(renamed);

  expect(lastSavedRow(put).url).toBe('assistant/agents/Tracker');
});

test('creating an agent with delegators updates those agents, not the new one', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.showAddAgent();
  comp.newAgent.name = 'Triage';
  comp.newAgent.delegators = ['Coordinator'];
  await comp.saveNewAgent();

  expect(put).toHaveBeenCalledTimes(2);

  // The new agent is written first, without a delegators field of its own.
  const created = savedRow(put, 0);
  expect(created.url).toBe('assistant/agents/Triage');
  expect(created.row.delegators).toBeUndefined();

  // Delegation lives on the delegating agent, so Coordinator is what changes.
  const delegator = savedRow(put, 1);
  expect(delegator.url).toBe('assistant/agents/Coordinator');
  expect(delegator.row.canDelegateTo).toEqual(['Hunter', 'Triage']);
  expect(comp.createAgentDialog).toBe(false);
});

test('creating an agent without delegators writes only the new agent', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.showAddAgent();
  comp.newAgent.name = 'Triage';
  await comp.saveNewAgent();

  expect(put).toHaveBeenCalledTimes(1);
});

test('a delegator already pointing at the name is left alone', async () => {
  const params = agenticParams();
  params.availableAgents[0].canDelegateTo = ['Hunter', 'Triage'];
  page.initAssistant(params);
  const put = mockPapi('put', {});

  comp.showAddAgent();
  comp.newAgent.name = 'Triage';
  comp.newAgent.delegators = ['Coordinator'];
  await comp.saveNewAgent();

  // No duplicate entry, and no pointless write.
  expect(put).toHaveBeenCalledTimes(1);
});

test('a failed delegator update still closes the dialog and names what failed', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});
  put.mockReset();
  put.mockImplementationOnce(async () => ({}));
  put.mockImplementationOnce(async () => { throw new Error('nope'); });

  comp.showAddAgent();
  comp.newAgent.name = 'Triage';
  comp.newAgent.delegators = ['Coordinator'];
  await comp.saveNewAgent();

  // The agent was created, so leaving the dialog open would imply it wasn't.
  expect(comp.createAgentDialog).toBe(false);
  const message = comp.$root.showError.mock.calls.at(-1)[0];
  expect(message).toContain('Coordinator');
});

test('one failing delegator does not stop the others', async () => {
  const params = agenticParams();
  params.availableAgents[1].isOrchestrator = true;
  page.initAssistant(params);
  const put = mockPapi('put', {});
  put.mockReset();
  put.mockImplementationOnce(async () => ({}));
  put.mockImplementationOnce(async () => { throw new Error('nope'); });
  put.mockImplementation(async () => ({}));

  comp.showAddAgent();
  comp.newAgent.name = 'Triage';
  comp.newAgent.delegators = ['Coordinator', 'Hunter'];
  await comp.saveNewAgent();

  // Create + both delegators attempted, and only the failure is reported.
  expect(put).toHaveBeenCalledTimes(3);
  const message = comp.$root.showError.mock.calls.at(-1)[0];
  expect(message).toContain('Coordinator');
  expect(message).not.toContain('Hunter');
});

test('an agent can be opened in Onion AI on a new session', () => {
  page.initAssistant(agenticParams());

  expect(comp.agentHeaders.map(h => h.value)).not.toContain('actions');
  expect(comp.chatWithAgentLink(page.agents[1])).toEqual({ name: 'assistant', query: { agent: 'Hunter' } });
});

test('deleting an agent goes through the page confirmation', async () => {
  page.initAssistant(agenticParams());
  const del = mockPapi('delete', {});
  const hunter = page.agents[1];

  expect(tmpl).toContain('@click.stop="ctx.confirmDelete(\'agent\', item, () => removeAgent(item))"');

  page.confirmDelete('agent', hunter, () => comp.removeAgent(hunter));
  expect(del).not.toHaveBeenCalled();
  expect(page.deleteTitle()).toBe(page.i18n.agentStudioDeleteAgentTitle);
  expect(page.deleteConfirmText()).toBe(page.i18n.agentStudioDeleteAgentConfirm);

  await page.performDelete();
  expect(del).toHaveBeenCalledWith('assistant/agents/Hunter');
  expect(page.agents.map(a => a.name)).toEqual(['Coordinator']);
});
