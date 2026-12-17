// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('../test_common.js');
require('../routes/assistant.js');
require('../routes/agentstudio.js');
require('./agentstudio-memories.js');

let page;
let comp;
let originalConsole;

const memoryParams = () => ({
  enabled: true,
  agentic: true,
  memoryEnabled: true,
  availableModels: [],
  availableSkills: [],
  availableAgents: [],
});

// Memories are fetched rather than delivered in the client parameters, so these
// tests drive the papi calls the Memory tab makes.
const memoryPage = (memories = [], total = memories.length) => ({
  data: { memories: memories, total: total, offset: 0, limit: 25 },
});

const storedMemory = (over = {}) => Object.assign({
  id: 'mem-1',
  memoryText: 'prefers dark mode',
  scope: 'user',
  targetUserId: 'user-1',
  userDefined: false,
  usageCount: 3,
  sessionId: 'sess-1',
  updateTime: '2026-08-18T12:00:00Z',
}, over);

beforeEach(() => {
  originalConsole = { log: console.log, error: console.error, warn: console.warn };
  console.log = jest.fn();
  console.error = jest.fn();
  console.warn = jest.fn();

  page = getComponent('agentstudio');
  comp = getComponent('agentstudio-memories');
  comp.ctx = page;
  resetPapi();

  comp.$root.isLicensed = jest.fn().mockReturnValue(true);
  comp.$root.user = { id: 'admin-1', roles: ['superuser'] };
  comp.$root.permissions = ['assistant/read', 'memory/read_all', 'memory/write_all', 'memory/write_global', 'memory/write_self'];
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

test('the memory page size persists separately from the agent and skill tables', () => {
  page.saveSetting = jest.fn();

  comp.memoryItemsPerPage = 250;
  comp.saveLocalSettings();
  expect(page.saveSetting).toHaveBeenCalledWith('memoryItemsPerPage', 250, 10);

  page.saveSetting.mockClear();
  page.saveLocalSettings();
  expect(page.saveSetting).not.toHaveBeenCalledWith('memoryItemsPerPage', expect.anything(), expect.anything());
});

test('the memory page size is restored from local storage', () => {
  localStorage['settings.agentstudio.memoryItemsPerPage'] = '250';

  comp.loadLocalSettings();

  expect(comp.memoryItemsPerPage).toBe(250);
});

test('changing the agent page size leaves the memory table alone', () => {
  const get = mockPapi('get', memoryPage());
  page.initAssistant(memoryParams());
  comp.memoryItemsPerPage = 10;

  page.itemsPerPage = 250;

  expect(comp.memoryItemsPerPage).toBe(10, 'the two page sizes are independent');
  expect(get).not.toHaveBeenCalled();
});

test('editing a memory needs the write permission for whose memory it is', () => {
  const own = { scope: 'user', targetUserId: 'me' };
  const others = { scope: 'user', targetUserId: 'someone-else' };
  const global = { scope: 'global', targetUserId: '' };
  const editable = () => [own, others, global].map(mem => comp.canEditMemory(mem));

  comp.$root.user = { id: 'me', roles: [] };
  comp.$root.permissions = ['memory/write_self'];
  expect(editable()).toEqual([true, false, false]);
  comp.$root.permissions = ['memory/write_all'];
  expect(editable()).toEqual([false, true, false]);
  comp.$root.permissions = ['memory/write_global'];
  expect(editable()).toEqual([false, false, true]);
  comp.$root.permissions = [];
  expect(editable()).toEqual([false, false, false]);
});

test('the scope choices follow the write permissions and keep the current scope', () => {
  const scopes = (scope) => comp.memoryScopeItems({ scope }).map(i => i.value);

  comp.$root.permissions = ['memory/write_self', 'memory/write_global'];
  expect(scopes('user')).toEqual(['user', 'global']);
  comp.$root.permissions = ['memory/write_self'];
  expect(scopes('user')).toEqual(['user']);
  expect(scopes('global')).toEqual(['user', 'global']);
  comp.$root.permissions = ['memory/write_global'];
  expect(scopes('user')).toEqual(['user', 'global']);
  expect(scopes('global')).toEqual(['global']);
  comp.$root.permissions = [];
  expect(scopes('user')).toEqual(['user']);
  expect(scopes('global')).toEqual(['global']);
});

test('a new memory starts in a scope the user can write', () => {
  comp.$root.permissions = ['memory/write_global'];
  comp.showAddMemory();
  expect(comp.newMemory.scope).toBe('global');

  comp.$root.permissions = ['memory/write_self'];
  comp.showAddMemory();
  expect(comp.newMemory.scope).toBe('user');

  comp.$root.permissions = ['memory/write_self', 'memory/write_global'];
  comp.showAddMemory();
  expect(comp.newMemory.scope).toBe('user');
});

test('memories are not fetched while memory is disabled', async () => {
  const get = mockPapi('get', memoryPage([storedMemory()]));
  page.initAssistant(Object.assign(memoryParams(), { memoryEnabled: false }));

  await comp.loadMemories();

  expect(get).not.toHaveBeenCalled();
});

test('loading memories sends the header\'s scope and search with the table\'s paging', async () => {
  const get = mockPapi('get', memoryPage([storedMemory()], 42));
  page.initAssistant(memoryParams());
  page.memoryScope = 'global';
  page.memorySearch = 'dark mode';
  comp.memoryPage = 3;
  comp.memoryItemsPerPage = 10;

  await comp.loadMemories();

  expect(get).toHaveBeenCalledWith('assistant/memories', {
    params: { scope: 'global', q: 'dark mode', limit: 10, offset: 20 },
  });
  expect(comp.memories.length).toBe(1);
  expect(comp.memoryTotal).toBe(42);
});

test('changing a filter returns to the first page', async () => {
  mockPapi('get', memoryPage());
  page.initAssistant(memoryParams());
  comp.memoryPage = 4;

  comp.onMemoryFilterChanged();

  expect(comp.memoryPage).toBe(1);
});

test('table paging options drive the next fetch', async () => {
  const get = mockPapi('get', memoryPage());
  page.initAssistant(memoryParams());

  comp.onMemoryOptions({ page: 2, itemsPerPage: 50 });

  expect(comp.memoryPage).toBe(2);
  expect(comp.memoryItemsPerPage).toBe(50);
  expect(get.mock.calls[0][1].params.offset).toBe(50);
});

test('expanding a memory snapshots it into a draft that is dropped on collapse', () => {
  page.initAssistant(memoryParams());
  comp.memories = [storedMemory()];

  const toggle = jest.fn();
  comp.onToggleMemory(comp.memories[0], toggle, {});
  expect(toggle).toHaveBeenCalled();

  const draft = comp.draftForMemory(comp.memories[0]);
  draft.memoryText = 'prefers light mode';
  expect(comp.memories[0].memoryText).toBe('prefers dark mode');
  expect(comp.memoryDirty(comp.memories[0])).toBe(true);

  comp.expandedMemories = ['mem-1'];
  comp.onToggleMemory(comp.memories[0], toggle, {});
  expect(comp.memoryDrafts['mem-1']).toBeUndefined();
});

test('a memory with no edits is not dirty', () => {
  page.initAssistant(memoryParams());
  comp.memories = [storedMemory()];

  comp.onToggleMemory(comp.memories[0], jest.fn(), {});

  expect(comp.memoryDirty(comp.memories[0])).toBe(false);
});

test('saving a memory writes the draft and reloads the page', async () => {
  const put = mockPapi('put', {});
  const get = mockPapi('get', memoryPage([storedMemory({ userDefined: true })]));
  page.initAssistant(memoryParams());
  comp.memories = [storedMemory()];

  comp.onToggleMemory(comp.memories[0], jest.fn(), {});
  comp.draftForMemory(comp.memories[0]).memoryText = 'prefers light mode';

  await comp.saveMemory(comp.memories[0]);

  expect(put).toHaveBeenCalledWith('assistant/memories/mem-1', {
    memoryText: 'prefers light mode',
    scope: 'user',
    targetUserId: 'user-1',
  });
  expect(get).toHaveBeenCalled();
});

test('moving a memory to global scope drops its owner', async () => {
  const put = mockPapi('put', {});
  mockPapi('get', memoryPage());
  page.initAssistant(memoryParams());
  comp.memories = [storedMemory()];

  comp.onToggleMemory(comp.memories[0], jest.fn(), {});
  comp.draftForMemory(comp.memories[0]).scope = 'global';

  await comp.saveMemory(comp.memories[0]);

  expect(put.mock.calls[put.mock.calls.length - 1][1]).toEqual({
    memoryText: 'prefers dark mode',
    scope: 'global',
    targetUserId: '',
  });
});

test('an empty memory is refused before any request', async () => {
  const put = mockPapi('put', {});
  page.initAssistant(memoryParams());
  comp.memories = [storedMemory()];

  comp.onToggleMemory(comp.memories[0], jest.fn(), {});
  comp.draftForMemory(comp.memories[0]).memoryText = '   ';

  await comp.saveMemory(comp.memories[0]);

  expect(put).not.toHaveBeenCalled();
  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.agentStudioMemoryTextRequired);
});

test('a failed save surfaces the error and clears the overlay', async () => {
  mockPapi('put', null, new Error('nope'));
  page.initAssistant(memoryParams());
  comp.memories = [storedMemory()];

  comp.onToggleMemory(comp.memories[0], jest.fn(), {});
  comp.draftForMemory(comp.memories[0]).memoryText = 'prefers light mode';

  await comp.saveMemory(comp.memories[0]);

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(comp.$root.stopLoading).toHaveBeenCalled();
});

test('deleting a memory calls the endpoint and reloads', async () => {
  const del = mockPapi('delete', {});
  const get = mockPapi('get', memoryPage());
  page.initAssistant(memoryParams());
  comp.memories = [storedMemory()];

  await comp.removeMemory(comp.memories[0]);

  expect(del).toHaveBeenCalledWith('assistant/memories/mem-1');
  expect(get).toHaveBeenCalled();
});

test('creating a memory posts it, closes the dialog and shows the tab', async () => {
  const post = mockPapi('post', {});
  const get = mockPapi('get', memoryPage());
  page.initAssistant(memoryParams());

  comp.showAddMemory();
  expect(comp.createMemoryDialog).toBe(true);
  comp.newMemory.memoryText = 'the DMZ is 10.4.0.0/16';
  comp.newMemory.scope = 'global';

  await comp.saveNewMemory();

  expect(post).toHaveBeenCalledWith('assistant/memories', {
    memoryText: 'the DMZ is 10.4.0.0/16',
    scope: 'global',
    targetUserId: '',
  });
  expect(comp.createMemoryDialog).toBe(false);
  expect(page.tab).toBe('memories');
  expect(get).toHaveBeenCalled();
});

test('a new memory with no text is refused before any request', async () => {
  const post = mockPapi('post', {});
  page.initAssistant(memoryParams());

  comp.showAddMemory();
  await comp.saveNewMemory();

  expect(post).not.toHaveBeenCalled();
  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.agentStudioMemoryTextRequired);
  expect(comp.createMemoryDialog).toBe(true);
});

test('a global memory shows every user as its owner', () => {
  expect(comp.memoryOwner(storedMemory({ scope: 'global', targetUserId: '' }))).toBe(comp.i18n.all);
  expect(comp.memoryOwner(storedMemory())).toBe('user-1');
});

test('a memory that has never been recalled says so', () => {
  comp.$root.formatDateTime = jest.fn().mockReturnValue('2026-08-18 12:00');

  expect(comp.memoryLastRecalled(storedMemory())).toBe(comp.i18n.agentStudioMemoryNeverRecalled);
  expect(comp.memoryLastRecalled(storedMemory({ lastUsedAt: '2026-08-18T12:00:00Z' }))).toBe('2026-08-18 12:00');
});
