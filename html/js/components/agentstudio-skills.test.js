// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('../test_common.js');
require('../routes/assistant.js');
require('../routes/agentstudio.js');
require('./agentstudio-agents.js');
require('./agentstudio-skills.js');

let page;
let comp;
let originalConsole;

const tmpl = require('fs').readFileSync(require('path').resolve(__dirname, '../../pages/agentstudio-skills.html'), 'utf8');

const agenticParams = () => ({
  enabled: true,
  agentic: true,
  availableModels: [
    { id: 'model-a', displayName: 'Model A', adapter: 'soai', enabled: true },
  ],
  availableSkills: [
    { name: 'hunt', tools: ['query', 'grid'], isSystem: true, enabled: true, personaAddendum: 'narrow queries' },
    { name: 'cases', tools: ['createCase'], isSystem: false, enabled: true },
  ],
  availableAgents: [
    { name: 'Coordinator', isOrchestrator: true, allowedSkills: ['hunt'], canDelegateTo: ['Hunter'], isSystem: true, enabled: true },
    { name: 'Hunter', isOrchestrator: false, allowedSkills: ['hunt', 'cases'], canDelegateTo: [], isSystem: false, enabled: true },
  ],
  availableTools: ['query', 'grid', 'createCase'],
  agentMapping: { Coordinator: 'model-a@soai' },
});

const savedRow = (putMock, call = 0) => ({
  url: putMock.mock.calls[call][0],
  row: putMock.mock.calls[call][1],
});

const lastSavedRow = (putMock) => savedRow(putMock, putMock.mock.calls.length - 1);

beforeEach(() => {
  originalConsole = { log: console.log, error: console.error, warn: console.warn };
  console.log = jest.fn();
  console.error = jest.fn();
  console.warn = jest.fn();

  page = getComponent('agentstudio');
  comp = getComponent('agentstudio-skills');
  comp.ctx = page;
  page.$refs = {};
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

test('expanding a skill opens its tools sub-tab', () => {
  page.initAssistant(agenticParams());

  comp.onToggleSkill(page.skills[0], jest.fn(), {});

  expect(comp.skillTabs['hunt']).toBe('tools');
});

test('skillUsedBy lists the agents granted a skill', () => {
  page.initAssistant(agenticParams());

  expect(comp.skillUsedBy('hunt')).toEqual(['Coordinator', 'Hunter']);
  expect(comp.skillUsedBy('cases')).toEqual(['Hunter']);
  expect(comp.skillUsedBy('missing')).toEqual([]);
});

test('the skill sort persists under the Agent Studio keys', () => {
  page.saveSetting = jest.fn();
  comp.sortBySkills = [{ key: 'name', order: 'desc' }];

  comp.saveLocalSettings();

  expect(page.saveSetting).toHaveBeenCalledWith('sortBySkills', 'name', 'name');
  expect(page.saveSetting).toHaveBeenCalledWith('sortDescSkills', 'desc', 'asc');
});

test('loadLocalSettings restores the skill sort, and leaves it alone when nothing is stored', () => {
  comp.sortBySkills = [{ key: 'name', order: 'asc' }];
  comp.loadLocalSettings();
  expect(comp.sortBySkills).toEqual([{ key: 'name', order: 'asc' }]);

  global.localStorage['settings.agentstudio.sortBySkills'] = 'usedBy';
  global.localStorage['settings.agentstudio.sortDescSkills'] = 'desc';
  comp.loadLocalSettings();
  expect(comp.sortBySkills).toEqual([{ key: 'usedBy', order: 'desc' }]);
});

test('a system skill persists only enabled and persona; a custom skill also its tools', () => {
  page.initAssistant(agenticParams());

  expect(comp.skillPayload(page.skills[0])).toEqual({ name: 'hunt', enabled: true, persona: 'narrow queries' });
  expect(comp.skillPayload(page.skills[1])).toEqual({ name: 'cases', enabled: true, tools: ['createCase'], persona: '' });
});

test('deleting a skill drops it from agents and open editors', async () => {
  const agents = getComponent('agentstudio-agents');
  agents.ctx = page;
  page.$refs = { agents };
  page.initAssistant(agenticParams());
  mockPapi('delete', {});
  const hunter = page.agents[1];
  agents.agentDrafts[hunter.id] = JSON.parse(JSON.stringify(hunter));

  await comp.removeSkill(page.skills.find(s => s.name === 'cases'));

  expect(page.skills.map(s => s.name)).toEqual(['hunt']);
  expect(page.agents[1].allowedSkills).toEqual(['hunt']);
  expect(agents.agentDrafts[hunter.id].allowedSkills).toEqual(['hunt']);
});

test('a failed skill delete leaves the skills, agents and open editors as they were', async () => {
  const agents = getComponent('agentstudio-agents');
  agents.ctx = page;
  page.$refs = { agents };
  page.initAssistant(agenticParams());
  mockPapi('delete', null, new Error('nope'));
  const hunter = page.agents[1];
  agents.agentDrafts[hunter.id] = JSON.parse(JSON.stringify(hunter));

  await comp.removeSkill(page.skills.find(s => s.name === 'cases'));

  expect(comp.$root.showError).toHaveBeenCalled();
  expect(page.skills.map(s => s.name)).toEqual(['hunt', 'cases']);
  expect(page.agents[1].allowedSkills).toEqual(['hunt', 'cases']);
  expect(agents.agentDrafts[hunter.id].allowedSkills).toEqual(['hunt', 'cases']);
});

test('deleting a skill before the Agents tab has opened still updates the agents', async () => {
  page.initAssistant(agenticParams());
  const del = mockPapi('delete', {});

  await comp.removeSkill(page.skills[0]);
  expect(del).not.toHaveBeenCalled();

  await comp.removeSkill(page.skills[1]);
  expect(del).toHaveBeenCalledWith('assistant/skills/cases');
  expect(page.agents[1].allowedSkills).toEqual(['hunt']);
});

test('creating a skill writes to the skills setting', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.showAddSkill();
  comp.newSkill.name = 'Triage';
  comp.newSkill.tools = ['query'];
  await comp.saveNewSkill();

  const saved = savedRow(put);
  expect(saved.url).toBe('assistant/skills/Triage');
  expect(saved.row).toEqual({ name: 'Triage', enabled: true, tools: ['query'], persona: '' });
  expect(comp.createSkillDialog).toBe(false);
});

test('creating a skill rejects a blank or duplicate name', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.newSkill = { name: ' ' };
  await comp.saveNewSkill();
  comp.newSkill = { name: 'Hunt' };
  await comp.saveNewSkill();

  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.agentStudioDuplicateName);
  expect(put).not.toHaveBeenCalled();
});

test('skillDirty is false without an edit', () => {
  page.initAssistant(agenticParams());

  expect(comp.skillDirty(page.skills[0])).toBe(false);
  comp.skillDrafts['hunt'] = JSON.parse(JSON.stringify(page.skills[0]));
  expect(comp.skillDirty(page.skills[0])).toBe(false);
  comp.skillDrafts['hunt'].persona = 'changed';
  expect(comp.skillDirty(page.skills[0])).toBe(true);
});

test('toggling a skill updates its row immediately', async () => {
  page.initAssistant(agenticParams());
  mockPapi('put', {});

  await comp.toggleSkillEnabled(page.skills[0]);

  expect(page.skills[0].enabled).toBe(false);
});

test('saves go to the assistant endpoints, never straight to config', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  await comp.toggleSkillEnabled(page.skills[0]);

  // Writing config/ directly would send the whole list and clobber other rows.
  expect(put.mock.calls[0][0]).toBe('assistant/skills/hunt');
  expect(put.mock.calls.some(c => c[0] === 'config/')).toBe(false);
});

test('duplicating a skill appends a custom copy with a free name', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  await comp.duplicateSkill(page.skills[0]);

  expect(savedRow(put).url).toBe('assistant/skills/hunt%20(copy)');
  expect(savedRow(put).row).toEqual({ name: 'hunt (copy)', enabled: true, tools: ['query', 'grid'], persona: 'narrow queries' });
  expect(page.skills.map(s => s.name)).toContain('hunt (copy)');
});

test('renaming a skill onto another skill is refused', async () => {
  page.initAssistant(agenticParams());
  const put = mockPapi('put', {});

  comp.skillDrafts['cases'] = Object.assign({}, page.skills[1], { name: 'hunt' });
  await comp.saveSkill(page.skills[1]);

  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.agentStudioDuplicateName);
  expect(put).not.toHaveBeenCalled();
});

test('a renamed skill is addressed by its new name on the next write', async () => {
  page.initAssistant(agenticParams());
  mockPapi('put', {});

  comp.expandedSkills = ['cases'];
  comp.skillDrafts['cases'] = Object.assign({}, page.skills[1], { name: 'triage' });
  await comp.saveSkill(page.skills[1]);
  expect(comp.expandedSkills).toEqual([]);
  expect(comp.skillDrafts['cases']).toBeUndefined();

  const renamed = page.skills.find(s => s.name === 'triage');
  expect(renamed.id).toBe('triage');

  const put = mockPapi('put', {});
  await comp.toggleSkillEnabled(renamed);

  expect(lastSavedRow(put).url).toBe('assistant/skills/triage');
});

test('deleting a skill goes through the page confirmation', async () => {
  page.initAssistant(agenticParams());
  const del = mockPapi('delete', {});
  const skill = page.skills.find(s => s.name === 'cases');

  expect(tmpl).toContain('@click.stop="ctx.confirmDelete(\'skill\', item, () => removeSkill(item))"');

  page.confirmDelete('skill', skill, () => comp.removeSkill(skill));
  expect(del).not.toHaveBeenCalled();
  expect(page.deleteTitle()).toBe(page.i18n.agentStudioDeleteSkillTitle);
  expect(page.deleteConfirmText()).toBe(page.i18n.agentStudioDeleteSkillConfirm);

  await page.performDelete();
  expect(del).toHaveBeenCalledWith('assistant/skills/cases');
  expect(page.skills.map(s => s.name)).toEqual(['hunt']);
});
