// Copyright 2026 Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('../test_common.js');
require('./alarms-manager.js');

let comp;

beforeEach(() => {
  comp = getComponent('alarms-manager');
  for (const [key, fn] of Object.entries(comp.computed || {})) {
    Object.defineProperty(comp, key, {
      get: () => fn.call(comp),
      set: () => {},
      configurable: true,
    });
  }
  resetPapi();
});

test('loadData populates alarms, metrics, states, nodes, destinations and users', async () => {
  comp.$root.isLicensed = jest.fn(() => true);
  const mockAlarms = [
    {
      id: 'alarm-1',
      name: 'CPU Alarm',
      metric: 'cpu',
      operator: 'gt',
      threshold: '80',
      durationSeconds: 120,
      severity: 'high',
      clearedSeverity: 'none',
      enabled: true,
    },
  ];
  const mockMetrics = [
    { metric: 'cpu', titleKey: 'metricsCpuUsage', keys: ['cpu_used'], labelKeys: ['cpuUsageAbbr'], type: 'numeric', units: 'percent' },
    { metric: 'memory', titleKey: 'metricsMemUsage', keys: ['memory_used'], labelKeys: ['memUsageAbbr'], type: 'numeric', units: 'percent' },
  ];
  const mockStates = [
    { alarmId: 'alarm-1', nodeId: 'sensor-1', status: 'alarm', currentValue: '85.4' },
  ];
  const mockNodes = [{ id: 'sensor-1' }, { id: 'manager-1' }];
  const mockDests = [{ id: 'soc-bell', name: 'SOC Bell' }];
  const mockUsers = [{ id: 'user-1', email: 'admin@soc.local' }];

  mockPapi('get', mockAlarms); // alarms
  mockPapi('get', mockMetrics); // alarms/metrics
  mockPapi('get', mockStates); // alarms/states
  mockPapi('get', mockNodes); // grid/
  mockPapi('get', mockDests); // notifications/destinations
  mockPapi('get', mockUsers); // users

  let emittedData = null;
  comp.$emit = jest.fn((evt, data) => {
    if (evt === 'alarms-loaded') emittedData = data;
  });

  await comp.loadData();

  expect(comp.alarms).toEqual(mockAlarms);
  expect(comp.metrics).toEqual(mockMetrics);
  expect(comp.states).toEqual(mockStates);
  expect(comp.nodes).toEqual(mockNodes);
  expect(comp.destinations).toEqual(mockDests);
  expect(comp.users).toEqual(mockUsers);
  expect(emittedData).toEqual(mockAlarms);
});

test('loadData immediately clears alarms and states and manages loading flag', async () => {
  comp.$root.isLicensed = jest.fn(() => false);
  comp.alarms = [{ id: 'old-alarm' }];
  comp.states = [{ alarmId: 'old-alarm' }];

  let wasClearedDuringLoad = false;
  let wasLoadingDuringLoad = false;
  comp.$root.papi.get = jest.fn(() => {
    wasClearedDuringLoad = comp.alarms.length === 0 && comp.states.length === 0;
    wasLoadingDuringLoad = comp.loading === true;
    return Promise.resolve({ data: [] });
  });

  await comp.loadData();

  expect(wasClearedDuringLoad).toBe(true);
  expect(wasLoadingDuringLoad).toBe(true);
  expect(comp.loading).toBe(false);
});

test('showAddAlarm initializes form defaults', () => {
  comp.metrics = [
    { metric: 'cpu', titleKey: 'metricsCpuUsage', keys: ['cpu_used'], type: 'numeric' },
  ];
  comp.showAddAlarm();
  expect(comp.alarmDialog).toBe(true);
  expect(comp.form.isEdit).toBe(false);
  expect(comp.form.name).toBe('');
  expect(comp.form.metric).toBe('cpu');
  expect(comp.form.metricKey).toBe('cpu_used');
  expect(comp.form.operator).toBe('gt');
  expect(comp.form.threshold).toBe('80');
  expect(comp.form.durationSeconds).toBe(120);
  expect(comp.form.severity).toBe('high');
  expect(comp.form.clearedSeverity).toBe('info');
  expect(comp.form.enabled).toBe(true);
});

test('operatorOptions filters based on metric type', () => {
  comp.metrics = [
    { metric: 'cpu', type: 'numeric' },
    { metric: 'process_status', type: 'string' },
    { metric: 'os_needs_restart', type: 'bool' },
  ];

  comp.form.metric = 'cpu';
  let ops = comp.getOperatorOptions().map(o => o.value);
  expect(ops).toContain('gt');
  expect(ops).toContain('lt');
  expect(ops).not.toContain('contains');

  comp.form.metric = 'process_status';
  ops = comp.getOperatorOptions().map(o => o.value);
  expect(ops).toContain('eq');
  expect(ops).toContain('ne');
  expect(ops).toContain('contains');
  expect(ops).not.toContain('gt');

  comp.form.metric = 'os_needs_restart';
  ops = comp.getOperatorOptions().map(o => o.value);
  expect(ops).toContain('eq');
  expect(ops).toContain('ne');
  expect(ops).not.toContain('contains');
  expect(ops).not.toContain('gt');
});

test('showEditAlarm populates form with existing alarm', () => {
  const alarm = {
    id: 'alarm-1',
    name: 'Memory Alarm',
    metric: 'memory',
    metricKey: 'memory_used',
    operator: 'gte',
    threshold: '90',
    durationSeconds: 300,
    severity: 'critical',
    clearedSeverity: 'info',
    destinations: ['soc-bell'],
    recipients: ['user-1'],
    note: 'Memory is exhausted',
    enabled: true,
  };

  comp.showEditAlarm(alarm);
  expect(comp.alarmDialog).toBe(true);
  expect(comp.form.isEdit).toBe(true);
  expect(comp.form.id).toBe('alarm-1');
  expect(comp.form.name).toBe('Memory Alarm');
  expect(comp.form.metric).toBe('memory');
  expect(comp.form.metricKey).toBe('memory_used');
  expect(comp.form.operator).toBe('gte');
  expect(comp.form.threshold).toBe('90');
  expect(comp.form.durationSeconds).toBe(300);
  expect(comp.form.severity).toBe('critical');
  expect(comp.form.clearedSeverity).toBe('info');
  expect(comp.form.destinations).toEqual(['soc-bell']);
  expect(comp.form.recipients).toEqual(['user-1']);
  expect(comp.form.note).toBe('Memory is exhausted');
});

test('showEditAlarm resets a non-empty metric key the metric no longer offers', () => {
  comp.metrics = [
    { metric: 'eps', keys: ['consumption_eps'] },
    { metric: 'disk', keys: ['disk_used_root', 'disk_used_nsm'] },
    { metric: 'net', keys: ['traffic_man_in', 'traffic_man_out', 'traffic_mon_in'] },
  ];

  comp.showEditAlarm({ id: 'alarm-1', metric: 'eps', metricKey: 'production_eps' });
  expect(comp.form.metricKey).toBe('consumption_eps');

  comp.showEditAlarm({ id: 'alarm-2', metric: 'disk', metricKey: 'disk_used_nsm' });
  expect(comp.form.metricKey).toBe('disk_used_nsm');

  // no key was ever saved: nothing to reset, the dialog shows the empty key
  comp.showEditAlarm({ id: 'alarm-3', metric: 'eps' });
  expect(comp.form.metricKey).toBe('');

  comp.showEditAlarm({ id: 'alarm-4', metric: 'failed_events', metricKey: 'failed_events' });
  expect(comp.form.metricKey).toBe('failed_events');

  // a net alarm saved with a key that no longer exists still falls back to the first key
  comp.showEditAlarm({ id: 'alarm-5', metric: 'net', metricKey: 'traffic_bogus' });
  expect(comp.form.metricKey).toBe('traffic_man_in');
});

test('showEditAlarm keeps an empty metric key and keeps the saved key when the metric offers no keys', () => {
  comp.metrics = [
    { metric: 'net', keys: ['traffic_man_in', 'traffic_man_out', 'traffic_mon_in'] },
    { metric: 'disk', keys: ['disk_used_root', 'disk_used_nsm'] },
  ];

  // an empty net key means monitor-in traffic, so it must survive the edit
  comp.showEditAlarm({ id: 'alarm-1', metric: 'net', metricKey: '' });
  expect(comp.form.metricKey).toBe('');

  comp.showEditAlarm({ id: 'alarm-2', metric: 'net', metricKey: undefined });
  expect(comp.form.metricKey).toBe('');

  // the same holds for any other multi-key metric
  comp.showEditAlarm({ id: 'alarm-3', metric: 'disk', metricKey: '' });
  expect(comp.form.metricKey).toBe('');

  comp.metrics = [];
  comp.showEditAlarm({ id: 'alarm-4', metric: 'disk', metricKey: 'disk_used_nsm' });
  expect(comp.form.metricKey).toBe('disk_used_nsm');

  comp.metrics = [{ metric: 'net', keys: [] }];
  comp.showEditAlarm({ id: 'alarm-5', metric: 'net', metricKey: 'traffic_mon_in' });
  expect(comp.form.metricKey).toBe('traffic_mon_in');

  comp.metrics = undefined;
  comp.showEditAlarm({ id: 'alarm-6', metric: 'eps', metricKey: 'production_eps' });
  expect(comp.form.metricKey).toBe('production_eps');
});

test('onMetricChange updates metricKey when metric changes', () => {
  comp.metrics = [
    { metric: 'cpu', keys: ['cpu_used'] },
    { metric: 'disk', keys: ['disk_used_root', 'disk_used_nsm'] },
  ];
  comp.form.metric = 'disk';
  comp.onMetricChange('disk');
  expect(comp.form.metricKey).toBe('disk_used_root');
});

test('saveAlarm creates new alarm via POST', async () => {
  comp.form = {
    isEdit: false,
    name: 'New Alarm',
    enabled: true,
    metric: 'cpu',
    metricKey: 'cpu_used',
    operator: 'gt',
    threshold: '75',
    durationSeconds: 60,
    severity: 'high',
    clearedSeverity: 'none',
    destinations: [],
    recipients: [],
    note: 'Note test',
  };

  const postMock = mockPapi('post', { id: 'new-id' });
  mockPapi('get', []); // loadData reload
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);

  comp.$emit = jest.fn();

  await comp.saveAlarm();

  expect(postMock).toHaveBeenCalledWith('alarms', expect.objectContaining({
    name: 'New Alarm',
    metric: 'cpu',
    threshold: '75',
    durationSeconds: 60,
  }));
  expect(comp.alarmDialog).toBe(false);
  expect(comp.$emit).toHaveBeenCalledWith('alarm-saved', expect.anything());
});

test('saveAlarm updates existing alarm via PUT', async () => {
  comp.form = {
    isEdit: true,
    id: 'alarm-1',
    name: 'Updated Alarm',
    enabled: false,
    metric: 'cpu',
    operator: 'gt',
    threshold: '85',
    durationSeconds: 120,
    severity: 'critical',
    clearedSeverity: 'info',
    destinations: ['soc-bell'],
    recipients: [],
    note: '',
  };

  const putMock = mockPapi('put', { id: 'alarm-1' });
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);

  await comp.saveAlarm();

  expect(putMock).toHaveBeenCalledWith('alarms/alarm-1', expect.objectContaining({
    name: 'Updated Alarm',
    enabled: false,
    durationSeconds: 120,
  }));
});

test('deleteAlarm deletes alarm via DELETE', async () => {
  comp.alarmToDelete = { id: 'alarm-1', name: 'To Delete' };
  comp.deleteAlarmDialog = true;

  const deleteMock = mockPapi('delete', null);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);

  comp.$emit = jest.fn();
  comp.$root.onAlarmDelete = jest.fn();

  await comp.deleteAlarm();

  expect(deleteMock).toHaveBeenCalledWith('alarms/alarm-1');
  expect(comp.deleteAlarmDialog).toBe(false);
  expect(comp.alarmToDelete).toBeNull();
  expect(comp.$root.onAlarmDelete).toHaveBeenCalledWith({ alarmId: 'alarm-1' });
  expect(comp.$emit).toHaveBeenCalledWith('alarm-deleted', { id: 'alarm-1', name: 'To Delete' });
});

test('alarm state helpers and formatting', () => {
  comp.states = [
    { alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm', currentValue: '92.0' },
    { alarmId: 'alarm-2', nodeId: 'node-1', status: 'ok', currentValue: '40.0' },
  ];
  comp.metrics = [
    { metric: 'cpu', titleKey: 'metricsCpuUsage' },
  ];
  comp.destinations = [
    { id: 'soc-bell', name: 'SOC Bell' },
    { id: 'unnamed-bell', name: '' },
  ];

  const activeAlarm = { id: 'alarm-1', metric: 'cpu', operator: 'gt', threshold: '80', durationSeconds: 120, severity: 'high', enabled: true };
  const okAlarm = { id: 'alarm-2', metric: 'cpu', operator: 'gt', threshold: '80', durationSeconds: 0, severity: 'high', enabled: true };
  const disabledAlarm = { id: 'alarm-3', metric: 'cpu', operator: 'gt', threshold: '80', enabled: false };

  expect(comp.isAlarmActive(activeAlarm)).toBe(true);
  expect(comp.isAlarmActive(okAlarm)).toBe(false);

  expect(comp.getAlarmStateColor(activeAlarm)).toBe('error');
  expect(comp.getAlarmStateColor(okAlarm)).toBe('success');
  expect(comp.getAlarmStateColor(disabledAlarm)).toBe('grey');

  expect(comp.getAlarmStateLabel(activeAlarm)).toBe(comp.i18n.alarmActive);
  expect(comp.getAlarmStateLabel(okAlarm)).toBe(comp.i18n.alarmCleared);
  expect(comp.getAlarmStateLabel(disabledAlarm)).toBe(comp.i18n.disabled);

  expect(comp.formatCondition(activeAlarm)).toBe('> 80 for 2 minutes');
  expect(comp.formatCondition(okAlarm)).toBe('> 80');

  // Localized alarmConditionFor template
  comp.i18n.alarmConditionFor = 'pendant {duration}';
  expect(comp.formatCondition(activeAlarm)).toBe('> 80 pendant 2 minutes');
  delete comp.i18n.alarmConditionFor;

  expect(comp.getCurrentValue(activeAlarm)).toBe('92.0');
  expect(comp.getDestinationName('soc-bell')).toBe('SOC Bell');
  expect(comp.getDestinationName('unknown-dest')).toBe('unknown-dest');

  expect(comp.getMetricDisplay({ metric: 'cpu', metricKey: 'cpu_used' })).toBe('CPU Usage');

  comp.metrics = [
    { metric: 'load', titleKey: 'metricsLoadAverage', keys: ['load1', 'load5'], labelKeys: ['metricsLoad1', 'metricsLoad5'] },
  ];
  comp.i18n.metricsLoadAverage = 'Load Average';
  comp.i18n.metricsLoad5 = '5m';
  expect(comp.getMetricDisplay({ metric: 'load', metricKey: 'load5' })).toBe('Load Average (5m)');

  comp.$root = {
    colorSeverity: (sev) => (sev === 'critical' ? 'red-darken-4' : 'grey'),
  };
  expect(comp.colorSeverity('critical')).toBe('red-darken-4');
  expect(comp.colorSeverity('info')).toBe('grey');
});

test('onAlarmStateUpdate inserts or updates alarm states in real time', () => {
  comp.states = [
    { alarmId: 'alarm-1', nodeId: 'node-1', status: 'ok', currentValue: '50.0' },
  ];

  // Update existing state
  comp.onAlarmStateUpdate({
    alarmId: 'alarm-1',
    nodeId: 'node-1',
    status: 'alarm',
    currentValue: '95.0',
  });

  expect(comp.states).toHaveLength(1);
  expect(comp.states[0].status).toBe('alarm');
  expect(comp.states[0].currentValue).toBe('95.0');

  // Insert new state
  comp.onAlarmStateUpdate({
    alarmId: 'alarm-2',
    nodeId: 'node-2',
    status: 'alarm',
    currentValue: '88.0',
  });

  expect(comp.states).toHaveLength(2);
  expect(comp.states[1].alarmId).toBe('alarm-2');
});

test('onAlarmDelete removes alarm from alarms list and corresponding states', () => {
  comp.alarms = [
    { id: 'alarm-1', name: 'Alarm 1' },
    { id: 'alarm-2', name: 'Alarm 2' },
  ];
  comp.states = [
    { alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm' },
    { alarmId: 'alarm-1', nodeId: 'node-2', status: 'alarm' },
    { alarmId: 'alarm-2', nodeId: 'node-1', status: 'ok' },
  ];

  comp.onAlarmDelete({ alarmId: 'alarm-1' });

  expect(comp.alarms).toEqual([{ id: 'alarm-2', name: 'Alarm 2' }]);
  expect(comp.states).toEqual([{ alarmId: 'alarm-2', nodeId: 'node-1', status: 'ok' }]);

  // Gracefully handles missing/invalid payload
  comp.onAlarmDelete(null);
  comp.onAlarmDelete({});
  expect(comp.alarms).toHaveLength(1);
});

test('saveAlarm notifies root onAlarmDelete when existing alarm is disabled', async () => {
  comp.form = {
    isEdit: true,
    id: 'alarm-1',
    name: 'Disabled Alarm',
    enabled: false,
    metric: 'cpu',
    operator: 'gt',
    threshold: '85',
    durationSeconds: 120,
    severity: 'critical',
  };
  comp.$root.onAlarmDelete = jest.fn();
  mockPapi('put', { id: 'alarm-1' });
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);
  mockPapi('get', []);

  await comp.saveAlarm();
  expect(comp.$root.onAlarmDelete).toHaveBeenCalledWith({ alarmId: 'alarm-1' });
});

test('created and unmounted subscribe and unsubscribe to alarm:delete', () => {
  comp.$root.subscribe = jest.fn();
  comp.$root.unsubscribe = jest.fn();

  comp.autoLoad = false;
  comp.created();
  expect(comp.$root.subscribe).toHaveBeenCalledWith('alarm:delete', comp.onAlarmDelete);

  comp.unmounted();
  expect(comp.$root.unsubscribe).toHaveBeenCalledWith('alarm:delete', comp.onAlarmDelete);
});

test('thresholdHint and booleanThresholdOptions computed properties', () => {
  comp.i18n = {
    unitPercent: 'Unit: percent',
    unitSeconds: 'Unit: seconds',
    unitPps: 'Unit: packets/s',
    alarmThresholdStringHint: 'Varies per metric. Ex: fault',
    trueLabel: 'True',
    falseLabel: 'False',
  };

  comp.metrics = [
    { metric: 'cpu', type: 'numeric', units: 'percent' },
    { metric: 'system_uptime', type: 'numeric', units: 'seconds' },
    { metric: 'net_drops', type: 'numeric', units: 'pps' },
    { metric: 'os_needs_restart', type: 'bool' },
    { metric: 'node_status', type: 'string' },
  ];

  comp.form.metric = 'cpu';
  expect(comp.thresholdHint).toBe('Unit: percent');
  expect(comp.selectedMetricType).toBe('numeric');

  comp.form.metric = 'system_uptime';
  expect(comp.thresholdHint).toBe('Unit: seconds');

  comp.form.metric = 'net_drops';
  expect(comp.thresholdHint).toBe('Unit: packets/s');

  comp.form.metric = 'os_needs_restart';
  expect(comp.thresholdHint).toBe('');
  expect(comp.selectedMetricType).toBe('bool');
  expect(comp.booleanThresholdOptions).toEqual([
    { title: 'True', value: 'true' },
    { title: 'False', value: 'false' },
  ]);

  comp.form.metric = 'node_status';
  expect(comp.thresholdHint).toBe('Varies per metric. Ex: fault');
  expect(comp.selectedMetricType).toBe('string');
});

test('tableHeaders filtering based on license and admin status', () => {
  comp.$root.isUserAdmin = () => true;
  comp.$root.isLicensed = (feat) => feat === 'ntf';
  comp.$root.FEAT_NTF = 'ntf';

  let headers = comp.tableHeaders;
  expect(headers.some(h => h.value === 'destinations')).toBe(true);
  expect(headers.some(h => h.value === 'clearedSeverity')).toBe(true);
  expect(headers.some(h => h.value === 'actions')).toBe(true);

  // Lowercase keys must match the slot names, which the HTML parser lowercases
  const currentValue = headers.find(h => h.value === 'currentValue');
  expect(currentValue.title).toBe(comp.$root.i18n.alarmLastValue);
  expect(currentValue.key).toBe('currentvalue');
  expect(headers.find(h => h.value === 'clearedSeverity').key).toBe('clearedseverity');

  // When unlicensed for notifications
  comp.$root.isLicensed = () => false;
  headers = comp.tableHeaders;
  expect(headers.some(h => h.value === 'destinations')).toBe(false);
  expect(headers.some(h => h.value === 'clearedSeverity')).toBe(false);
  expect(headers.some(h => h.value === 'actions')).toBe(true);

  // When non-admin and unlicensed
  comp.$root.isUserAdmin = () => false;
  headers = comp.tableHeaders;
  expect(headers.some(h => h.value === 'destinations')).toBe(false);
  expect(headers.some(h => h.value === 'clearedSeverity')).toBe(false);
  expect(headers.some(h => h.value === 'actions')).toBe(false);
});

test('loadData skips destinations and users when unlicensed for notifications', async () => {
  comp.$root.isLicensed = () => false;
  comp.$root.FEAT_NTF = 'ntf';
  comp.$root.startLoading = jest.fn();
  comp.$root.stopLoading = jest.fn();

  const getAlarmsSpy = jest.spyOn(comp, 'getAlarms').mockResolvedValue();
  const getMetricsSpy = jest.spyOn(comp, 'getMetrics').mockResolvedValue();
  const getStatesSpy = jest.spyOn(comp, 'getStates').mockResolvedValue();
  const getNodesSpy = jest.spyOn(comp, 'getNodes').mockResolvedValue();
  const getDestinationsSpy = jest.spyOn(comp, 'getDestinations').mockResolvedValue();
  const getUsersSpy = jest.spyOn(comp, 'getUsers').mockResolvedValue();

  await comp.loadData();

  expect(getAlarmsSpy).toHaveBeenCalled();
  expect(getMetricsSpy).toHaveBeenCalled();
  expect(getStatesSpy).toHaveBeenCalled();
  expect(getNodesSpy).toHaveBeenCalled();
  expect(getDestinationsSpy).not.toHaveBeenCalled();
  expect(getUsersSpy).not.toHaveBeenCalled();
});


test('alarms-manager template references root functions directly without removed helpers', () => {
  const fs = require('fs');
  const path = require('path');
  const tmplPath = path.resolve(__dirname, '../../pages/alarms-manager.html');
  const tmpl = fs.readFileSync(tmplPath, 'utf8');

  expect(tmpl).toContain('$root.isUserAdmin()');
  expect(tmpl).toContain('$root.isLicensed($root.FEAT_NTF)');
  expect(tmpl).not.toContain('isSuperuser');
  expect(tmpl).not.toContain('notificationsLicensed');
});

test('alarms-manager template sets autofocus on alarm name field', () => {
  const fs = require('fs');
  const path = require('path');
  const tmplPath = path.resolve(__dirname, '../../pages/alarms-manager.html');
  const tmpl = fs.readFileSync(tmplPath, 'utf8');

  const match = tmpl.match(/<v-text-field[^>]*data-aid="alarm_form_name"[^>]*>/);
  expect(match).not.toBeNull();
  expect(match[0]).toContain('autofocus');
});

test('saveAlarm validates form and aborts when invalid', async () => {
  const validateSpy = jest.fn().mockResolvedValue({ valid: false });
  comp.$refs = {
    alarmForm: {
      validate: validateSpy,
    },
  };
  const postMock = mockPapi('post', {});

  await comp.saveAlarm();

  expect(validateSpy).toHaveBeenCalled();
  expect(postMock).not.toHaveBeenCalled();
});

test('alarms-manager template does not disable save button and wires form submit', () => {
  const fs = require('fs');
  const path = require('path');
  const tmplPath = path.resolve(__dirname, '../../pages/alarms-manager.html');
  const tmpl = fs.readFileSync(tmplPath, 'utf8');

  expect(tmpl).toContain('@submit.prevent="saveAlarm"');
  const saveBtn = tmpl.match(/<v-btn[^>]*data-aid="alarm_form_save"[^>]*>/);
  expect(saveBtn).not.toBeNull();
  expect(saveBtn[0]).not.toContain(':disabled');
});

test('alarms-manager template adds required indicator to required field labels', () => {
  const fs = require('fs');
  const path = require('path');
  const tmplPath = path.resolve(__dirname, '../../pages/alarms-manager.html');
  const tmpl = fs.readFileSync(tmplPath, 'utf8');

  expect(tmpl).toContain(':label="i18n.alarmName + \' *\'"');
  expect(tmpl).toContain(':label="i18n.alarmMetric + \' *\'"');
  expect(tmpl).toContain(':label="i18n.alarmOperator + \' *\'"');
  expect(tmpl).toContain(':label="i18n.alarmThreshold + \' *\'"');
  expect(tmpl).toContain(':label="i18n.alarmSeverity + \' *\'"');
});


describe('recommended alarms', () => {
  const recommended = [
    { name: 'Root Disk Usage', metric: 'disk', metricKey: 'disk_used_root', operator: 'gt', threshold: '95', severity: 'critical' },
    { name: 'NSM Disk Usage', metric: 'disk', metricKey: 'disk_used_nsm', operator: 'gt', threshold: 95, severity: 'critical' },
    { name: 'Low PCAP Retention', metric: 'pcap_retention', operator: 'lt', threshold: '1', severity: 'critical' },
  ];
  let originalParameters;
  let originalSelectedGridId;
  const domNodes = [];
  function mount(el) {
    document.body.appendChild(el);
    domNodes.push(el);
    return el;
  }

  beforeEach(() => {
    originalParameters = comp.$root.parameters;
    originalSelectedGridId = comp.$root.selectedGridId;
    comp.$root.parameters = { grid: { recommendedAlarms: recommended } };
    comp.$root.log = jest.fn();
    comp.alarms = [];
    comp.alarmsLoaded = true;
    comp.loadPromise = null;
    comp.recommendedDialog = false;
    comp.recommendedDuplicateDialog = false;
    comp.recommendedSelected = [];
    comp.recommendedFailures = [];
    comp.recommendedAddedMessage = '';
    comp.recommendedReturnFocus = null;
    comp.$el = undefined;
    comp.$emit = jest.fn();
  });

  afterEach(() => {
    comp.$root.parameters = originalParameters;
    comp.$root.selectedGridId = originalSelectedGridId;
    while (domNodes.length) domNodes.pop().remove();
    comp.$el = undefined;
  });

  test('recommendedAlarms keeps list order, marks used names and drops invalid names', () => {
    comp.$root.parameters = { grid: { recommendedAlarms: [
      recommended[0],
      { name: '', metric: 'cpu' },
      { name: 42, metric: 'cpu' },
      { name: '   ', metric: 'cpu' },
      { metric: 'cpu' },
      null,
      recommended[1],
    ] } };
    comp.alarms = [{ id: 'a', name: ' nsm disk usage ' }];

    expect(comp.recommendedAlarms).toEqual([
      { index: 0, alarm: recommended[0], used: false },
      { index: 6, alarm: recommended[1], used: true },
    ]);
  });

  test('recommendedAlarms reads the local grid parameters whichever grid is selected', () => {
    comp.$root.selectedGridId = 'subgrid-1';
    expect(comp.recommendedAlarms.map(e => e.alarm.name)).toEqual(['Root Disk Usage', 'NSM Disk Usage', 'Low PCAP Retention']);

    comp.$root.selectedGridId = '';
    expect(comp.recommendedAlarms).toHaveLength(3);
  });

  test('recommendedAlarms and hasRecommendedAlarms are empty when recommended alarms are missing', () => {
    for (const params of [{}, { grid: {} }, { grid: { recommendedAlarms: [] } }, { grid: { recommendedAlarms: 'bad' } }, null]) {
      comp.$root.parameters = params;
      expect(comp.recommendedAlarms).toEqual([]);
      expect(comp.hasRecommendedAlarms).toBe(false);
    }
    comp.$root.parameters = { grid: { recommendedAlarms: recommended } };
    expect(comp.hasRecommendedAlarms).toBe(true);
  });

  test('isAlarmNameUsed ignores case and surrounding spaces', () => {
    comp.alarms = [{ id: 'a', name: '  Root Disk Usage ' }, { id: 'b' }];
    expect(comp.isAlarmNameUsed('root disk usage')).toBe(true);
    expect(comp.isAlarmNameUsed('  ROOT DISK USAGE  ')).toBe(true);
    expect(comp.isAlarmNameUsed('NSM Disk Usage')).toBe(false);
    expect(comp.isAlarmNameUsed(undefined)).toBe(false);
  });

  test('showAddRecommended ticks only unused names', async () => {
    comp.alarms = [{ id: 'a', name: 'NSM Disk Usage' }];
    comp.recommendedFailures = [{ name: 'old', reason: 'boom' }];
    await comp.showAddRecommended();
    expect(comp.recommendedDialog).toBe(true);
    expect(comp.recommendedSelected).toEqual([0, 2]);
    expect(comp.recommendedFailures).toEqual([]);
  });

  test('showAddRecommended waits for an in-flight load', async () => {
    comp.$root.isLicensed = jest.fn(() => false);
    let resolveAlarms;
    comp.$root.papi.get = jest.fn((path) => {
      if (path === 'alarms') {
        return new Promise(resolve => { resolveAlarms = resolve; });
      }
      return Promise.resolve({ data: [] });
    });

    const load = comp.loadData();
    expect(comp.alarmsLoaded).toBe(false);
    const show = comp.showAddRecommended();
    resolveAlarms({ data: [{ id: 'a', name: 'Root Disk Usage' }] });
    await load;
    await show;

    expect(comp.loadPromise).toBeNull();
    expect(comp.recommendedDialog).toBe(true);
    expect(comp.recommendedSelected).toEqual([1, 2]);
  });

  test('a failed alarm load hides the empty state button and blocks showAddRecommended', async () => {
    comp.$root.isLicensed = jest.fn(() => false);
    comp.$root.showError = jest.fn();
    const loadFailure = new Error('fail');
    comp.$root.papi.get = jest.fn((path) => {
      if (path === 'alarms') {
        return Promise.reject(loadFailure);
      }
      return Promise.resolve({ data: [] });
    });

    comp.alarmsLoadError = new Error('stale');
    const load = comp.loadData();
    expect(comp.alarmsLoadError).toBeNull();
    await load;

    expect(comp.alarmsLoaded).toBe(false);
    expect(comp.alarmsLoadError).toBe(loadFailure);

    comp.$root.showError.mockClear();
    await comp.showAddRecommended();
    expect(comp.recommendedDialog).toBe(false);
    expect(comp.$root.showError).toHaveBeenCalledTimes(1);
    expect(comp.$root.showError).toHaveBeenCalledWith(loadFailure);

    const fs = require('fs');
    const path = require('path');
    const tmpl = fs.readFileSync(path.resolve(__dirname, '../../pages/alarms-manager.html'), 'utf8');
    expect(tmpl).toContain('v-if="$root.isUserAdmin() && hasRecommendedAlarms && alarmsLoaded"');
  });

  test('addRecommended opens the duplicate dialog when a used name is ticked', () => {
    comp.alarms = [{ id: 'a', name: 'Root Disk Usage' }];
    comp.importRecommended = jest.fn();
    comp.recommendedSelected = [0, 1];
    expect(comp.selectedDuplicateNames()).toEqual(['Root Disk Usage']);
    comp.addRecommended();
    expect(comp.recommendedDuplicateDialog).toBe(true);
    expect(comp.importRecommended).not.toHaveBeenCalled();

    comp.recommendedDuplicateDialog = false;
    comp.recommendedSelected = [1, 2];
    expect(comp.selectedDuplicateNames()).toEqual([]);
    comp.addRecommended();
    expect(comp.recommendedDuplicateDialog).toBe(false);
    expect(comp.importRecommended).toHaveBeenCalledTimes(1);
  });

  test('buildRecommendedPayload normalizes the recommended alarm like saveAlarm', () => {
    const payload = comp.buildRecommendedPayload({ id: 'x', name: 'Disk', threshold: 95, durationSeconds: '30', metric: 'disk' });
    expect(payload).toEqual({ name: 'Disk', threshold: '95', durationSeconds: 30, enabled: true, metric: 'disk' });

    expect(comp.buildRecommendedPayload({ name: 'Disk', threshold: '1', enabled: false }).enabled).toBe(false);
    expect(comp.buildRecommendedPayload({ name: 'Disk', threshold: '1', durationSeconds: 'abc' }).durationSeconds).toBe(0);

    expect(comp.buildRecommendedPayload({ id: 'x', name: 'Disk', metric: 'cpu' }).threshold).toBe('');
    expect(comp.buildRecommendedPayload({ name: 'Disk', threshold: null }).threshold).toBe('');
    expect(comp.buildRecommendedPayload({ name: 'Disk', threshold: 'true' }).threshold).toBe('true');
    expect(comp.buildRecommendedPayload({ id: 'x', name: 'Disk' })).not.toHaveProperty('id');
  });

  test('recommendedDescriptionIds names the condition, severity and exists chip', () => {
    expect(comp.recommendedDescriptionIds({ index: 2, used: false })).toBe('alarms_recommended_2_condition alarms_recommended_2_severity');
    expect(comp.recommendedDescriptionIds({ index: 0, used: true })).toBe('alarms_recommended_0_condition alarms_recommended_0_severity alarms_recommended_0_exists');
  });

  test('importRecommended posts each selected recommended alarm without an id, reloads and closes', async () => {
    comp.$root.parameters = { grid: { recommendedAlarms: [{ ...recommended[0], id: 'should-drop' }, recommended[1], recommended[2]] } };
    comp.$root.startLoading = jest.fn();
    comp.$root.stopLoading = jest.fn();
    comp.$root.replaceActionVar = jest.fn((content, varName, value) => `${varName}=${value}`);
    comp.$root.papi.post = jest.fn().mockResolvedValue({});
    comp.loadData = jest.fn().mockResolvedValue();
    comp.recommendedDialog = true;
    comp.recommendedSelected = [0, 2];
    comp.recommendedAddedMessage = 'stale';

    await comp.importRecommended();

    expect(comp.$root.papi.post).toHaveBeenCalledTimes(2);
    expect(comp.$root.papi.post.mock.calls[0][0]).toBe('alarms');
    expect(comp.$root.papi.post.mock.calls[0][1]).not.toHaveProperty('id');
    expect(comp.$root.papi.post.mock.calls[0][1].name).toBe('Root Disk Usage');
    expect(comp.$root.papi.post.mock.calls[1][1].name).toBe('Low PCAP Retention');
    expect(comp.$root.stopLoading).toHaveBeenCalled();
    expect(comp.loading).toBe(false);
    expect(comp.recommendedDialog).toBe(false);
    expect(comp.recommendedFailures).toEqual([]);
    expect(comp.$root.replaceActionVar).toHaveBeenCalledWith(comp.i18n.alarmRecommendedAdded, 'count', '2');
    expect(comp.recommendedAddedMessage).toBe('count=2');
    expect(comp.loadData).toHaveBeenCalled();
    expect(comp.$emit).toHaveBeenCalledWith('alarm-saved');
    expect(comp.$root.log).not.toHaveBeenCalled();
  });

  test('importRecommended keeps going past a failure and reports it', async () => {
    const failure = new Error('bad');
    comp.$root.startLoading = jest.fn();
    comp.$root.stopLoading = jest.fn();
    comp.$root.showError = jest.fn();
    comp.$root.localizeMessage = jest.fn(() => 'server said no');
    comp.$root.replaceActionVar = jest.fn((content, varName, value) => `${varName}=${value}`);
    comp.$root.papi.post = jest.fn()
      .mockResolvedValueOnce({})
      .mockRejectedValueOnce(failure)
      .mockResolvedValueOnce({});
    comp.loadData = jest.fn().mockResolvedValue();
    comp.recommendedDialog = true;
    comp.recommendedDuplicateDialog = true;
    comp.recommendedSelected = [0, 1, 2];

    await comp.importRecommended();

    expect(comp.$root.papi.post).toHaveBeenCalledTimes(3);
    expect(comp.$root.localizeMessage).toHaveBeenCalledTimes(1);
    expect(comp.$root.localizeMessage).toHaveBeenCalledWith(failure);
    expect(comp.recommendedFailures).toEqual([{ name: 'NSM Disk Usage', reason: 'server said no' }]);
    expect(comp.recommendedSelected).toEqual([1]);
    expect(comp.$root.replaceActionVar).toHaveBeenCalledWith(comp.i18n.alarmRecommendedAdded, 'count', '2');
    expect(comp.recommendedAddedMessage).toBe('count=2');
    expect(comp.recommendedDialog).toBe(true);
    expect(comp.recommendedDuplicateDialog).toBe(false);
    expect(comp.$root.stopLoading).toHaveBeenCalled();
    expect(comp.loadData).toHaveBeenCalled();
    expect(comp.$emit).toHaveBeenCalledWith('alarm-saved');
    expect(comp.$root.showError).not.toHaveBeenCalled();
    expect(comp.$root.log).toHaveBeenCalledTimes(1);
    expect(comp.$root.log).toHaveBeenCalledWith('Failed to add recommended alarm: Error: bad');
  });

  test('importRecommended stops loading when every post fails and keeps names as text', async () => {
    const hostile = '<img src=x onerror=alert(1)>';
    comp.$root.parameters = { grid: { recommendedAlarms: [{ name: hostile, metric: 'cpu', operator: 'gt', threshold: '1', severity: 'low' }] } };
    comp.$root.startLoading = jest.fn();
    comp.$root.stopLoading = jest.fn();
    comp.$root.showError = jest.fn();
    comp.$root.localizeMessage = jest.fn(() => 'server said no');
    comp.$root.replaceActionVar = jest.fn((content, varName, value) => `${varName}=${value}`);
    comp.$root.papi.post = jest.fn().mockRejectedValue(new Error('bad'));
    comp.loadData = jest.fn().mockResolvedValue();
    comp.recommendedSelected = [0];
    comp.recommendedAddedMessage = 'stale';

    await comp.importRecommended();

    expect(comp.$root.stopLoading).toHaveBeenCalled();
    expect(comp.loading).toBe(false);
    expect(comp.recommendedFailures).toEqual([{ name: hostile, reason: 'server said no' }]);
    expect(comp.recommendedSelected).toEqual([0]);
    expect(comp.recommendedAddedMessage).toBe('');
    expect(comp.$root.replaceActionVar).not.toHaveBeenCalled();
    expect(comp.$root.showError).not.toHaveBeenCalled();

    const fs = require('fs');
    const path = require('path');
    const tmpl = fs.readFileSync(path.resolve(__dirname, '../../pages/alarms-manager.html'), 'utf8');
    expect(tmpl).toContain('data-aid="alarms_recommended_failed"');
    expect(tmpl).toContain('<li v-for="(failure, idx) in recommendedFailures" :key="idx">{{ failure.name }}: {{ failure.reason }}</li>');
    expect(tmpl).not.toContain('v-html');
  });

  test('onAlarmStatesReset removes the alarm states and keeps the alarm', () => {
    comp.alarms = [{ id: 'alarm-1' }, { id: 'alarm-2' }];
    comp.states = [
      { alarmId: 'alarm-1', nodeId: 'n1' },
      { alarmId: 'alarm-1', nodeId: 'n2' },
      { alarmId: 'alarm-2', nodeId: 'n1' },
    ];
    comp.onAlarmStatesReset({ alarmId: 'alarm-1' });
    expect(comp.alarms).toHaveLength(2);
    expect(comp.states).toEqual([{ alarmId: 'alarm-2', nodeId: 'n1' }]);

    comp.onAlarmStatesReset(null);
    comp.onAlarmStatesReset({});
    expect(comp.states).toHaveLength(1);
  });

  test('created and unmounted subscribe to alarm:states-reset', () => {
    comp.$root.subscribe = jest.fn();
    comp.$root.unsubscribe = jest.fn();
    comp.autoLoad = false;
    comp.created();
    expect(comp.$root.subscribe).toHaveBeenCalledWith('alarm:states-reset', comp.onAlarmStatesReset);
    comp.unmounted();
    expect(comp.$root.unsubscribe).toHaveBeenCalledWith('alarm:states-reset', comp.onAlarmStatesReset);
  });

  test('recommendedDialog watcher does not emit', () => {
    comp.watch.recommendedDialog.call(comp, true);
    comp.watch.recommendedDialog.call(comp, false);
    expect(comp.$emit).not.toHaveBeenCalled();
  });

  test('showAddRecommended records the focused opener and restore returns focus to it', async () => {
    const opener = mount(document.createElement('button'));
    opener.focus();
    expect(document.activeElement).toBe(opener);

    await comp.showAddRecommended();
    expect(comp.recommendedReturnFocus).toBe(opener);
    expect(comp.recommendedDialog).toBe(true);

    mount(document.createElement('button')).focus();
    expect(document.activeElement).not.toBe(opener);

    comp.watch.recommendedDialog.call(comp, false);

    expect(document.activeElement).toBe(opener);
    expect(comp.recommendedReturnFocus).toBeNull();
  });

  test('showAddRecommended returns to the explicit Options button, not the active element', async () => {
    const optionsButton = mount(document.createElement('button'));
    mount(document.createElement('button')).focus();

    await comp.showAddRecommended(optionsButton);
    expect(comp.recommendedReturnFocus).toBe(optionsButton);

    comp.watch.recommendedDialog.call(comp, false);
    expect(document.activeElement).toBe(optionsButton);
  });

  test('showAddRecommended records the return focus even when alarms are not loaded', async () => {
    comp.alarmsLoaded = false;
    const optionsButton = mount(document.createElement('button'));

    await comp.showAddRecommended(optionsButton);

    expect(comp.recommendedReturnFocus).toBe(optionsButton);
    expect(comp.recommendedDialog).toBe(false);
  });

  test('recommendedDialog(true) does not move focus', async () => {
    const opener = mount(document.createElement('button'));
    opener.focus();
    await comp.showAddRecommended();

    const other = mount(document.createElement('button'));
    other.focus();
    comp.watch.recommendedDialog.call(comp, true);
    expect(document.activeElement).toBe(other);
  });

  test('restoreRecommendedFocus falls back to the add alarm button when the opener was removed', async () => {
    const opener = mount(document.createElement('button'));
    opener.focus();
    await comp.showAddRecommended();

    opener.remove();
    const addButton = mount(Object.assign(document.createElement('button'), { id: 'grid-add-alarm-button' }));

    comp.watch.recommendedDialog.call(comp, false);
    expect(document.activeElement).toBe(addButton);
    expect(comp.recommendedReturnFocus).toBeNull();
  });

  test('restoreRecommendedFocus falls back to the alarms table when there is no add button', async () => {
    const opener = mount(document.createElement('button'));
    opener.focus();
    await comp.showAddRecommended();
    opener.remove();

    const root = mount(document.createElement('div'));
    const table = document.createElement('div');
    table.setAttribute('data-aid', 'alarms_table');
    table.tabIndex = -1;
    root.appendChild(table);
    comp.$el = root;

    comp.watch.recommendedDialog.call(comp, false);
    expect(document.activeElement).toBe(table);
  });

  test('restoreRecommendedFocus treats document.body as no opener', async () => {
    const addButton = mount(Object.assign(document.createElement('button'), { id: 'grid-add-alarm-button' }));

    await comp.showAddRecommended(document.body);
    expect(comp.recommendedReturnFocus).toBe(document.body);

    comp.watch.recommendedDialog.call(comp, false);
    expect(document.activeElement).toBe(addButton);
    expect(comp.recommendedReturnFocus).toBeNull();
  });

  test('restoreRecommendedFocus does not throw when no focus target exists', async () => {
    await comp.showAddRecommended(document.body);
    comp.$el = undefined;
    expect(() => comp.watch.recommendedDialog.call(comp, false)).not.toThrow();
    expect(comp.recommendedReturnFocus).toBeNull();
  });
});

test('recommended alarms dialogs are wired with data-aids and handlers', () => {
  const fs = require('fs');
  const path = require('path');
  const tmpl = fs.readFileSync(path.resolve(__dirname, '../../pages/alarms-manager.html'), 'utf8');

  expect(tmpl).toContain('v-model="recommendedDialog"');
  expect(tmpl).toContain('data-aid="alarms_recommended_dialog"');
  expect(tmpl).toContain('@click="recommendedDialog = false" data-aid="alarms_recommended_cancel"');
  expect(tmpl).toContain(':disabled="recommendedSelected.length === 0 || loading" @click="addRecommended()" data-aid="alarms_recommended_add"');
  expect(tmpl).toContain('v-model="recommendedSelected" :value="entry.index"');

  expect(tmpl).toContain('v-model="recommendedDuplicateDialog"');
  expect(tmpl).toContain('data-aid="alarms_recommended_duplicate_dialog"');
  expect(tmpl).toContain('@click="recommendedDuplicateDialog = false" data-aid="alarms_recommended_duplicate_cancel"');
  expect(tmpl).toContain(':disabled="loading" @click="importRecommended()" data-aid="alarms_recommended_duplicate_confirm"');
  expect(tmpl).toContain('v-for="(name, idx) in selectedDuplicateNames()"');
});

test('recommended alarms dialogs are labelled by their card titles', () => {
  const fs = require('fs');
  const path = require('path');
  const tmpl = fs.readFileSync(path.resolve(__dirname, '../../pages/alarms-manager.html'), 'utf8');

  expect(tmpl).toContain('aria-labelledby="alarms_recommended_title" data-aid="alarms_recommended_dialog"');
  expect(tmpl).toContain('<v-card-title id="alarms_recommended_title"');
  expect(tmpl).toContain('aria-labelledby="alarms_recommended_duplicate_title" data-aid="alarms_recommended_duplicate_dialog"');
  expect(tmpl).toContain('<v-card-title id="alarms_recommended_duplicate_title"');
});

test('recommended alarms add announcement uses a polite live region bound to recommendedAddedMessage', () => {
  const fs = require('fs');
  const path = require('path');
  const tmpl = fs.readFileSync(path.resolve(__dirname, '../../pages/alarms-manager.html'), 'utf8');

  expect(tmpl).toContain('<div class="d-sr-only" role="status" aria-live="polite" aria-atomic="true" data-aid="alarms_recommended_added_announcement">{{ recommendedAddedMessage }}</div>');

  const en = global.i18n.getLocalizedTranslations('en-US');
  expect(typeof en.alarmRecommendedAdded).toBe('string');
  expect(en.alarmRecommendedAdded).toContain('{count}');
});

test('recommended alarms i18n keys are defined', () => {
  const en = global.i18n.getLocalizedTranslations('en-US');
  for (const key of ['alarmNoAlarms', 'alarmRecommendedHint', 'alarmAddRecommended', 'alarmRecommendedDescription',
    'alarmRecommendedExists', 'alarmRecommendedDuplicateTitle', 'alarmRecommendedDuplicateMessage',
    'alarmRecommendedAddAnyway', 'alarmRecommendedFailed', 'alarmRecommendedAdded', 'gridOptionsRecommendedAlarmsHint']) {
    expect(typeof en[key]).toBe('string');
    expect(en[key].length).toBeGreaterThan(0);
  }
});
