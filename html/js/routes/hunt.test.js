// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('../test_common.js');
require('../components/alert-investigation.js');
require('./hunt.js');

let comp;

beforeEach(() => {
  comp = getComponent("hunt");
  resetPapi();
  comp.$root.initializeCharts = () => { };
  comp.$el = { querySelectorAll: () => [] };
  comp.$root.user = { id: 'analyst-1', roles: ['analyst'] };
  comp.created();
});

test('hunt sets dateRange to epoch for detections', () => {
  comp.isCategory = cat => cat === 'detections';
  comp.relativeTimeEnabled = false;
  comp.dateRange = '';
  comp.$router.resolve = jest.fn();
  comp.$router.resolve.mockReturnValue({ fullPath: 'mock-path' });
  comp.loadData = jest.fn();
  
  comp.zone = 'Asia/Tokyo';
  jest.useFakeTimers().setSystemTime(new Date('2026-12-16T16:34:00.000Z'));

  comp.hunt();
  jest.useRealTimers();

  expect(comp.dateRange).toBe('1970/01/01 09:00:00 AM - 2026/12/17 01:34:00 AM');
  expect(comp.loadData).toHaveBeenCalledTimes(1);
  expect(comp.$router.resolve).toHaveBeenCalledTimes(2);
});

test('hunt builds the relative dateRange in the chosen zone, not the browser zone', () => {
  // Browser in US/Eastern at 11:34 local, which is 16:34 UTC.
  moment.tz.setDefault('America/New_York');
  jest.useFakeTimers().setSystemTime(new Date('2026-12-16T16:34:00.000Z'));
  comp.isCategory = cat => cat === 'hunt';
  comp.relativeTimeEnabled = true;
  comp.relativeTimeValue = 24;
  comp.relativeTimeUnit = 30; // RELATIVE_TIME_HOURS
  comp.zone = 'UTC';
  comp.dateRange = 'stale - range';
  comp.$router.resolve = jest.fn();
  comp.$router.resolve.mockReturnValue({ fullPath: 'mock-path' });
  comp.loadData = jest.fn();

  comp.hunt();
  jest.useRealTimers();
  moment.tz.setDefault('UTC');

  expect(comp.dateRange).toBe('2026/12/15 04:34:00 PM - 2026/12/16 04:34:00 PM');
});

test('hunt relative time units map to moment units', () => {
  jest.useFakeTimers().setSystemTime(new Date('2026-12-16T16:34:00.000Z'));
  comp.zone = 'UTC';
  comp.dateRange = '';
  comp.relativeTimeValue = 2;
  const start = unit => {
    comp.relativeTimeUnit = unit;
    return comp.getStartDate().toISOString();
  };

  expect(start(10)).toBe('2026-12-16T16:33:58.000Z');
  expect(start(20)).toBe('2026-12-16T16:32:00.000Z');
  expect(start(30)).toBe('2026-12-16T14:34:00.000Z');
  expect(start(40)).toBe('2026-12-14T16:34:00.000Z');
  expect(start(50)).toBe('2026-12-02T16:34:00.000Z');
  expect(start(60)).toBe('2026-10-16T16:34:00.000Z');
  jest.useRealTimers();
});

test('hunt reads an absolute dateRange in the chosen zone', () => {
  moment.tz.setDefault('America/New_York');
  comp.zone = 'UTC';
  comp.dateRange = '2026/12/16 01:00:00 AM - 2026/12/16 11:34:00 AM';

  const start = comp.getStartDate().toISOString();
  const end = comp.getEndDate().toISOString();
  moment.tz.setDefault('UTC');

  expect(start).toBe('2026-12-16T01:00:00.000Z');
  expect(end).toBe('2026-12-16T11:34:00.000Z');
});

test('hunt date picker preselects use the chosen zone', () => {
  comp.relativeTimeEnabled = false;
  comp.zone = 'Asia/Tokyo';
  comp.dateRange = '2026/12/16 01:00:00 AM - 2026/12/16 11:34:00 AM';
  comp.$root.generateDatePickerPreselects = jest.fn().mockReturnValue({});
  const orig$ = global.$;
  global.$ = jest.fn(() => ({ daterangepicker: jest.fn(), on: jest.fn() }));

  comp.setupDateRangePicker();
  global.$ = orig$;

  expect(comp.$root.generateDatePickerPreselects).toHaveBeenCalledWith('Asia/Tokyo');
});

test('hunt does not set dateRange to epoch for non-detections category', () => {
  comp.isCategory = cat => cat === 'alerts';
  comp.relativeTimeEnabled = false;
  const existingDateRange = '2023/01/01 12:00:00 PM - 2023/01/02 12:00:00 PM';
  comp.dateRange = existingDateRange;
  comp.$router.resolve = jest.fn();
  comp.$router.resolve.mockReturnValue({ fullPath: 'mock-path' });
  comp.loadData = jest.fn();
  
  comp.hunt();

  expect(comp.dateRange).toBe(existingDateRange);
  expect(comp.loadData).toHaveBeenCalledTimes(1);
  expect(comp.$router.resolve).toHaveBeenCalledTimes(2);
});

test('localizeValue', () => {
  expect(comp.localizeValue('foo')).toBe('foo');
  expect(comp.localizeValue('__missing__')).toBe('*Missing');
  expect(comp.localizeValue(123)).toBe(123);
  expect(comp.localizeValue(null)).toBe(null);
});

test('removeDataFromView', () => {
  const a = {};
  const b = {};
  const c = { count: 10 };
  data = [a, b, c];
  comp.totalEvents = 11;

  comp.removeDataItemFromView(data, a);
  expect(comp.totalEvents).toBe(10);
  expect(data.length).toBe(2);

  comp.removeDataItemFromView(data, c);
  expect(comp.totalEvents).toBe(0);
  expect(data.length).toBe(1);

  // Removing non-existent item should be no-op
  comp.removeDataItemFromView(data, a);
  expect(comp.totalEvents).toBe(0);
  expect(data.length).toBe(1);

  // Ensure totalEvents never drops below 0 (shouldn't, but double check)
  comp.removeDataItemFromView(data, b);
  expect(comp.totalEvents).toBe(0);
  expect(data.length).toBe(0);
});

test('sortEventsAscending', () => {
  const index = [ 'x' ];
  const desc = [ false ];
  const item1 = { 'x': 1 };
  const item2 = { 'x': 2 };
  const item3 = { 'x': 3 };
  const unsorted = [item1, item2, item3];
  const sorted = comp.sortEvents(unsorted, index, desc);
  expect(sorted.length).toBe(unsorted.length);
  expect(sorted[0]).toBe(item1);
  expect(sorted[1]).toBe(item2);
  expect(sorted[2]).toBe(item3);
});

test('sortEventsDescending', () => {
  const index = [ 'x' ];
  const desc = [ true ];
  const item1 = { 'x': 1 };
  const item2 = { 'x': 2 };
  const item3 = { 'x': 3 };
  const unsorted = [item1, item2, item3];
  const sorted = comp.sortEvents(unsorted, index, desc);
  expect(sorted.length).toBe(unsorted.length);
  expect(sorted[2]).toBe(item1);
  expect(sorted[1]).toBe(item2);
  expect(sorted[0]).toBe(item3);
});

test('sortAlertsAscending', () => {
  const index = [ 'x' ];
  const desc = [ false ];
  const item1 = { 'x': 1 };
  const item2 = { 'x': 2 };
  const item3 = { 'x': 3 };
  const unsorted = [item1, item2, item3];
  const sorted = comp.sortEvents(unsorted, index, desc);
  expect(sorted.length).toBe(unsorted.length);
  expect(sorted[0]).toBe(item1);
  expect(sorted[1]).toBe(item2);
  expect(sorted[2]).toBe(item3);
});

test('sortAlertsDescending', () => {
  const index = [ 'event.severity_label' ];
  const desc = [ false ];
  const item1 = { 'event.severity_label': 'low' };
  const item2 = { 'event.severity_label': 'medium' };
  const item3 = { 'event.severity_label': 'high' };
  const item4 = { 'event.severity_label': 'critical' };
  const unsorted = [item2, item3, item4, item1];
  const sorted = comp.sortEvents(unsorted, index, desc);
  expect(sorted.length).toBe(unsorted.length);
  expect(sorted[0]).toBe(item1);
  expect(sorted[1]).toBe(item2);
  expect(sorted[2]).toBe(item3);
  expect(sorted[3]).toBe(item4);
});

test('sortAlertsAscending', () => {
  const index = [ 'event.severity_label' ];
  const desc = [ true ];
  const item1 = { 'event.severity_label': 'low' };
  const item2 = { 'event.severity_label': 'medium' };
  const item3 = { 'event.severity_label': 'high' };
  const item4 = { 'event.severity_label': 'critical' };
  const unsorted = [item2, item3, item4, item1];
  const sorted = comp.sortEvents(unsorted, index, desc);
  expect(sorted.length).toBe(unsorted.length);
  expect(sorted[3]).toBe(item1);
  expect(sorted[2]).toBe(item2);
  expect(sorted[1]).toBe(item3);
  expect(sorted[0]).toBe(item4);
});

test('saveTimezone', () => {
  comp.zone = "Foo/Bar";
  comp.saveTimezone();
  expect(comp.$root.getZone()).toBe("Foo/Bar");
  localStorage.removeItem('timezone');
});

test('collapsedSections persist across reloads', () => {
  const origParams = comp.params;
  comp.params = {};
  comp.collapsedSections = [];

  comp.toggleShowSection('hunt-graphs');
  expect(comp.collapsedSections).toEqual(['hunt-graphs']);

  comp.collapsedSections = [];
  comp.loadLocalSettings();
  expect(comp.collapsedSections).toEqual(['hunt-graphs']);

  // back to all-expanded clears the stored setting
  comp.toggleShowSection('hunt-graphs');
  expect(localStorage['settings.' + comp.category + '.collapsedSections']).toBeUndefined();

  comp.params = origParams;
});

test('removeFilter', () => {
  comp.query = "abc def | groupby foo bar*";
  comp.$router.resolve = jest.fn();
  let toggle = false;
  comp.$router.resolve.mockImplementation(() => {
    toggle = !toggle;
    return { fullPath: toggle ? 'A' : 'B' };
  });

  comp.removeFilter('def');
  expect(comp.query).toBe("abc  | groupby foo bar*");

  comp.removeFilter('abc');
  expect(comp.query).toBe("* | groupby foo bar*");

  // no-op
  comp.removeFilter('*');
  expect(comp.query).toBe("* | groupby foo bar*");
});

test('removeGroupBy', () => {
  comp.query = "abc | groupby foo bar*";
  comp.queryGroupBys = [['foo', 'bar*']];
  comp.$router.resolve = jest.fn();
  let toggle = false;
  comp.$router.resolve.mockImplementation(() => {
    toggle = !toggle;
    return { fullPath: toggle ? 'A' : 'B' };
  });

  comp.removeGroupBy(0, 0);
  expect(comp.query).toBe("abc | groupby bar*");

  comp.query = "abc | groupby foo bar*";
  comp.queryGroupBys = [['foo', 'bar*']];
  comp.removeGroupBy(0, 1);
  expect(comp.query).toBe("abc | groupby foo");

  comp.query = "abc | groupby bar*";
  comp.queryGroupBys = [['bar*']];
  comp.removeGroupBy(0, 0);
  expect(comp.query).toBe("abc");

  // no-op
  comp.query = "abc";
  comp.queryGroupBys = [];
  comp.removeGroupBy(0, 0);
  expect(comp.query).toBe("abc");

  comp.query = "abc | groupby foo bar* | groupby a b";
  comp.queryGroupBys = [['foo', 'bar*'], ['a', 'b']];
  comp.removeGroupBy(1, 1);
  expect(comp.query).toBe("abc | groupby foo bar* | groupby a");

  // Remove entire group
  comp.query = "abc | groupby foo bar* | groupby a b";
  comp.queryGroupBys = [['foo','bar*'],['a','b']];
  comp.removeGroupBy(1, -1);
  expect(comp.query).toBe("abc | groupby foo bar*");

  expect(comp.$router.resolve).toHaveBeenCalledTimes(10);
});

test('removeSortBy', () => {
  comp.query = "abc | sortby foo bar^";
  comp.$router.resolve = jest.fn();
  let toggle = false;
  comp.$router.resolve.mockImplementation(() => {
    toggle = !toggle;
    return { fullPath: toggle ? 'A' : 'B' };
  });

  comp.removeSortBy('foo');
  expect(comp.query).toBe("abc | sortby bar^");

  comp.removeSortBy('bar^');
  expect(comp.query).toBe("abc");

  // no-op
  comp.removeSortBy('bar^');
  expect(comp.query).toBe("abc");

  comp.query = "abc | sortby foo bar^ | groupby xyz";
  comp.removeSortBy('foo');
  expect(comp.query).toBe("abc | sortby bar^ | groupby xyz");

  comp.removeSortBy('bar^');
  expect(comp.query).toBe("abc | groupby xyz");

  // no-op
  comp.removeSortBy('bar^');
  expect(comp.query).toBe("abc | groupby xyz");

  expect(comp.$router.resolve).toHaveBeenCalledTimes(12);
});

test('formatCaseSummary', () => {
  const caseObj = {id:"12", title:"This is a case title"};
  const summary = comp.formatCaseSummary(caseObj);
  expect(summary).toBe('This is a case title');
});

test('formatSafeString', () => {
  const longstr =  "123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890";
  const expected = "1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567...";
  comp.safeStringMaxLength = 100;
  const actual = comp.formatSafeString(longstr);
  expect(actual).toBe(expected);
});

test('toggleEscalationMenu', () => {
  comp.escalateRelatedEventsEnabled = true;
  const domEvent = {target: 'target'};
  const event = {id:"33",foo:"bar"};
  comp.$nextTick = function(fn) { fn(); };
  comp.toggleEscalationMenu(domEvent, event, 2);
  expect(comp.escalationMenuTarget).toBe('target');
  expect(comp.escalationItem).toBe(event);
  expect(comp.escalationGroupIdx).toBe(2);
  expect(comp.escalationMenuVisible).toBe(true);
});

test('toggleEscalationMenuAlreadyOpen', () => {
  comp.escalateRelatedEventsEnabled = true;
  const domEvent = {clientX: 12, clientY: 34};
  const event = {id:"33",foo:"bar"};
  comp.quickActionVisible = true;
  comp.escalationMenuVisible = true;
  comp.toggleEscalationMenu(domEvent, event, 2);
  expect(comp.quickActionVisible).toBe(false);
  expect(comp.escalationMenuVisible).toBe(false);
});

function validateCase(
    name, template, mod, dataset, severity, message,
    expectedTitle, expectedDescription, expectedSeverity, expectedTemplate) {
  const item = {
    "rule.name": name,
    "rule.case_template": template,
    "event.module": mod,
    "event.dataset": dataset,
    "event.severity": severity,
    "message": message,
  };
  const caseObj = comp.buildCase(item)
  expect(caseObj.title).toBe(expectedTitle);
  expect(caseObj.description).toBe(expectedDescription);
  expect(caseObj.severity).toBe(expectedSeverity);
  expect(caseObj.template).toBe(expectedTemplate);
}

test('buildCase', () => {
  comp.escalateRelatedEventsEnabled = true;

  // has rule name and message, etc (happy path)
  validateCase('myTitle', 'myTemplate', 'myModule', 'myDataset', 'mySeverity', 'myMessage',
      'myTitle', comp.i18n.caseEscalatedDescription, 'mySeverity', 'myTemplate');

  // missing rule name, module, and dataset
  validateCase('', 'myTemplate', '', '', 'mySeverity', 'myMessage',
      'Event Escalation from SOC', comp.i18n.caseEscalatedDescription, 'mySeverity', 'myTemplate');

  // missing rule name but has module
  validateCase('', 'myTemplate', 'myModule', '', 'mySeverity', 'myMessage',
      'Event Escalation from SOC: myModule', comp.i18n.caseEscalatedDescription, 'mySeverity', 'myTemplate');

  // missing rule name but has dataset
  validateCase('', 'myTemplate', '', 'myDataset', 'mySeverity', 'myMessage',
      'Event Escalation from SOC: myDataset', comp.i18n.caseEscalatedDescription, 'mySeverity', 'myTemplate');

  // missing rule name but has module and dataset
  validateCase('', 'myTemplate', 'myModule', 'myDataset', 'mySeverity', 'myMessage',
      'Event Escalation from SOC: myModule - myDataset', comp.i18n.caseEscalatedDescription, 'mySeverity', 'myTemplate');
  validateCase(null, 'myTemplate', 'myModule', 'myDataset', 'mySeverity', 'myMessage',
      'Event Escalation from SOC: myModule - myDataset', comp.i18n.caseEscalatedDescription, 'mySeverity', 'myTemplate');

  // missing message
  comp.escalateRelatedEventsEnabled = false;
  validateCase('myTitle', 'myTemplate', 'myModule', 'myDataset', 'mySeverity', '',
      'myTitle', '{\"rule.name\":\"myTitle\",\"rule.case_template\":\"myTemplate\",\"event.module\":\"myModule\",\"event.dataset\":\"myDataset\",\"event.severity\":\"mySeverity\",\"message\":\"\"}', 'mySeverity', 'myTemplate');

  comp.escalateRelatedEventsEnabled = true;
  validateCase('myTitle', 'myTemplate', 'myModule', 'myDataset', 'mySeverity', '',
      'myTitle', comp.i18n.caseEscalatedDescription, 'mySeverity', 'myTemplate');

  // missing severity
  validateCase('myTitle', 'myTemplate', 'myModule', 'myDataset', '', 'myMessage',
      'myTitle', comp.i18n.caseEscalatedDescription, '', 'myTemplate');

  // missing template
  validateCase('myTitle', '', 'myModule', 'myDataset', 'mySeverity', 'myMessage',
      'myTitle', comp.i18n.caseEscalatedDescription, 'mySeverity', '');

});

test('applyQuerySubstitutions', () => {
  comp.$root.user = {id:'123'};
  const queries = [{ query: 'foo'}, { query: 'bar:{myId}' }];
  const newQueries = comp.applyQuerySubstitutions(queries);
  expect(newQueries).toBe(queries);
  expect(newQueries[0].query).toBe('foo');
  expect(newQueries[1].query).toBe('bar:123');
});

test('initHunt shows a licensed query only on a grid where it is available', async () => {
  comp.$root.user = { id: '123' };
  comp.hunt = jest.fn();
  const params = () => ({
    queries: [
      { name: 'Default', query: '* | groupby rule.name' },
      { name: 'By Assessment', query: '* | groupby event.so_alerttriage.assessment*', license: 'oai' },
    ],
  });

  comp.$root.isLicensed = jest.fn().mockReturnValue(false);
  await comp.initHunt(params());
  expect(comp.queries.map(q => q.name)).toEqual(['Default']);
  expect(comp.query).toBe('* | groupby rule.name');
  expect(comp.$root.isLicensed).toHaveBeenCalledWith('oai');

  comp.$root.isLicensed = jest.fn().mockReturnValue(true);
  comp.$root.parameters.assistant = { enabled: true, agentic: true };
  await comp.initHunt(params());
  expect(comp.queries.map(q => q.name)).toEqual(['Default', 'By Assessment']);
  expect(comp.query).toBe('* | groupby rule.name');
  delete comp.$root.parameters.assistant;
});

test('isAgenticEnabled', () => {
  comp.$root.isLicensed = jest.fn(feat => feat !== 'ttr');

  expect(comp.isAgenticEnabled({ query: '*' })).toBe(true);
  expect(comp.isAgenticEnabled({ query: '*', license: 'ttr' })).toBe(false);
  expect(comp.isAgenticEnabled({ query: '*', license: 'rpt' })).toBe(true);

  const oai = { query: '*', license: 'oai' };
  expect(comp.isAgenticEnabled(oai)).toBe(false);
  comp.$root.parameters.assistant = { enabled: false, agentic: true };
  expect(comp.isAgenticEnabled(oai)).toBe(false);
  comp.$root.parameters.assistant = { enabled: true, agentic: false };
  expect(comp.isAgenticEnabled(oai)).toBe(false);
  comp.$root.parameters.assistant = { enabled: true, agentic: true };
  expect(comp.isAgenticEnabled(oai)).toBe(true);
  delete comp.$root.parameters.assistant;
});

test('lookupSocIds', () => {
  comp.$root.users = [{id:'12345678-1234-5678-0123-123456789012', email:'test@test.invalid'}];
  var record = { 'so_case.assigneeId': '123'}; // invalid UUID
  comp.lookupSocIds(record);
  expect(record['so_case.assigneeId']).toBe('123');

  var record = { 'assigneeId': '12345678-1234-5678-0123-123456789012'}; // invalid key
  comp.lookupSocIds(record);
  expect(record['assigneeId']).toBe('12345678-1234-5678-0123-123456789012');

  var record = { 'so_case.assigneeId': '12345678-1234-5678-0123-123456789012'};
  comp.lookupSocIds(record);
  expect(record['so_case.assigneeId']).toBe('test@test.invalid');

  var record = { 'so_case.userId': '12345678-1234-5678-0123-123456789012'};
  comp.lookupSocIds(record);
  expect(record['so_case.userId']).toBe('test@test.invalid');

  var record = { 'so_case.userId': '00000000-0000-0000-0000-000000000000', 'so_case.assigneeId': '00000000-0000-0000-0000-000000000001'};
  comp.lookupSocIds(record);
  expect(record['so_case.userId']).toBe(comp.$root.i18n.systemUser);
  expect(record['so_case.assigneeId']).toBe(comp.$root.i18n.agentUser);
});

test('getQuery', async () => {
  comp.query = "a:1 OR b:2";
  comp.queryBaseFilter = "c:3";
  comp.filterToggles = [{ enabled: true, filter: "e:4" }, { enabled: false, filter: "f:5", exclusive: true }];
  mock = mockPapi("get", {'data':'(a:1 OR b:2) AND c:3 AND e:4 AND NOT f:5'});

  const newQuery = await comp.getQuery();
  const params = { params: { query: 'a:1 OR b:2', field: '', value: 'c:3 AND e:4 AND NOT f:5', scalar: true, mode: 'INCLUDE', condense: true } };
  expect(mock).toHaveBeenCalledWith('query/filtered', params);
  expect(newQuery).toBe("(a:1 OR b:2) AND c:3 AND e:4 AND NOT f:5");
});

test('getQuery deep link skips exclusive toggle exclusions', async () => {
  comp.query = "a:1";
  comp.queryBaseFilter = "c:3";
  comp.filterToggles = [{ enabled: true, filter: "e:4", exclusive: true }, { enabled: false, filter: "f:5", exclusive: true }, { enabled: true, filter: "g:6" }];
  comp.deepLinked = true;
  mock = mockPapi("get", {'data':'a:1 AND c:3 AND e:4 AND g:6'});

  await comp.getQuery();
  expect(mock).toHaveBeenCalledWith('query/filtered', { params: { query: 'a:1', field: '', value: 'c:3 AND e:4 AND g:6', scalar: true, mode: 'INCLUDE', condense: true } });
});

test('buildGroupByNew', () => {
  comp.groupBys = ['foo', 'bar'];
  var route = comp.buildGroupByRoute('car');
  expect(route.query.groupByField).toBe('car');
  expect(route.query.groupByGroup).toBe(1);
});

test('buildGroupByNewRoute', () => {
  comp.groupBys = ['foo', 'bar'];
  var route = comp.buildGroupByNewRoute('car');
  expect(route.query.groupByField).toBe('car');
  expect(route.query.groupByGroup).toBe(-1);
});

test('constructGroupMetrics', () => {
  var data = [{value: 12, keys: ['foo', 'bar']}, {value:3, keys:['car']}];
  var records = comp.constructChartMetrics(data);
  expect(records.length).toBe(2);
  expect(records[0].value).toBe(12);
  expect(records[0].keys.length).toBe(1);
  expect(records[0].keys[0]).toBe('foo, bar');
  expect(records[1].value).toBe(3);
  expect(records[1].keys[0]).toBe('car');
  expect(records[1].keys.length).toBe(1);
});

test('populateGroupByTables', () => {
  var metrics = {
    "groupby_0|foo": [{ value: 37, keys: ['moo'] }],
    "groupby_0|foo|bar": [{ value: 23, keys: ['moo', 'mar'] }],
    "groupby_1|car": [{ value: 9, keys: ['mis'] }],
  }

  comp.groupBySortBy = "foo";
  comp.groupBySortDesc = false;

  comp.queryGroupByOptions = [[],["maximize"]];
  var result = comp.populateGroupByTables(metrics);
  expect(comp.groupBys.length).toBe(2);
  expect(comp.groupBys[0].title).toBe("foo, bar");
  expect(comp.groupBys[0].fields.length).toBe(2);
  expect(comp.groupBys[0].data[0].count).toBe(23);
  expect(comp.groupBys[0].data[0].foo).toBe('moo');
  expect(comp.groupBys[0].data[0].bar).toBe('mar');
  expect(comp.groupBys[0].headers).toStrictEqual([{title: 'Count', value:'count'}, {title: 'foo', value: 'foo'}, {title: 'bar', value: 'bar'}]);
  expect(comp.groupBys[0].chart_metrics).toStrictEqual([{value: 23, keys:['moo, mar']}]);
  expect(comp.groupBys[0].sortBy).toStrictEqual([{ key: "foo", order: "asc" }]);
  expect(comp.groupBys[0].maximized).toBe(false);
  expect(comp.groupBys[1].title).toBe("car");
  expect(comp.groupBys[1].fields.length).toBe(1);
  expect(comp.groupBys[1].data[0].count).toBe(9);
  expect(comp.groupBys[1].data[0].car).toBe('mis');
  expect(comp.groupBys[1].headers).toStrictEqual([{title: 'Count', value:'count'}, {title: 'car', value: 'car'}]);
  expect(comp.groupBys[1].chart_metrics).toStrictEqual([{value: 9, keys:['mis']}]);
  expect(comp.groupBys[1].sortBy).toStrictEqual([{ key: "count", order: "desc" }]);
  expect(comp.groupBys[1].maximized).toBe(true);

  // Now include action column
  comp.aggregationActionsEnabled = true;
  result = comp.populateGroupByTables(metrics);
  expect(comp.groupBys[0].headers).toStrictEqual([{title: '', value: ''}, {title: 'Count', value:'count'}, {title: 'foo', value: 'foo'}, {title: 'bar', value: 'bar'}]);
  expect(comp.groupBys[1].headers).toStrictEqual([{title: '', value: ''}, {title: 'Count', value:'count'}, {title: 'car', value: 'car'}]);
});

test('populateGroupByTables sorts an assessment group by assessment', () => {
  const metrics = {
    "groupby_0|event.so_alerttriage.assessment|rule.name": [
      { value: 40, keys: [10, 'A'] },
      { value: 2, keys: [90, 'B'] },
      { value: 9, keys: ['__missing__', 'C'] },
    ],
  };
  comp.queryGroupByOptions = [[]];

  comp.groupBySortBy = '';
  comp.populateGroupByTables(metrics);
  expect(comp.groupBys[0].sortBy).toStrictEqual([{ key: 'event.so_alerttriage.assessment', order: 'desc' }]);
  expect(comp.groupBys[0].headers[1]).toMatchObject({ title: 'AI Assessment', value: 'event.so_alerttriage.assessment', sort: comp.sortByAssessment });
  expect(comp.groupBys[0].data[0]['event.so_alerttriage.assessment']).toBe(10);
  expect(comp.groupBys[0].data[2]['event.so_alerttriage.assessment']).toBe(comp.i18n.__missing__);

  // A sort saved from a view without this column does not apply.
  comp.groupBySortBy = 'source.ip';
  comp.groupBySortDesc = false;
  comp.populateGroupByTables(metrics);
  expect(comp.groupBys[0].sortBy).toStrictEqual([{ key: 'event.so_alerttriage.assessment', order: 'desc' }]);

  comp.groupBySortBy = 'count';
  comp.groupBySortDesc = true;
  comp.populateGroupByTables(metrics);
  expect(comp.groupBys[0].sortBy).toStrictEqual([{ key: 'count', order: 'desc' }]);
});

test('displayTable', () => {
  var group = {chart_type: 'pie'};
  comp.groupBys = [group];
  comp.displayTable(group, 0);
  expect(group.chart_type).toBe('');
});

test('displayPieChart', () => {
  var group = {chart_type: ''};
  comp.groupBys = [group];
  comp.queryGroupByOptions = [[]];
  comp.displayPieChart(group, 0);
  expect(group.chart_type).toBe('pie');
});

test('displaySankeyChart', () => {
  var group = {chart_type: ''};
  group.data = [{ count: 10, foo: 'mog', bar: 'mop' }, { count: 1, foo: 'moo', bar: 'mar' }, { count: 12, foo: 'moo', bar: 'car' }, { count: 2, foo: 'moo', bar: 'mog' }, { count: 2, foo: 'mop', bar: 'moo' },{ count: 2, foo: 'moo', bar: 'moo' }, { count: 3, foo: 'mop', bar: 'baz' }]
  group.fields = ['foo', 'bar'];
  comp.groupBys = [group];
  comp.queryGroupByOptions = [[]];
  comp.displaySankeyChart(group, 0);
  expect(group.chart_type).toBe('sankey');
  expect(group.chart_data.flowMax).toBe(15);
  expect(group.chart_data.datasets[0].data).toStrictEqual([
    {
      "flow": 10,
      "from": "mog",
      "to": "mop",
    },
    {
      "flow": 1,
      "from": "moo",
      "to": "mar",
    },
    {
      "flow": 12,
      "from": "moo",
      "to": "car",
    },
    {
      "flow": 2,
      "from": "moo",
      "to": "mog",
    },
    {
      "flow": 3,
      "from": "mop",
      "to": "baz",
    },
  ]);
});

test('displayBarChart', () => {
  var group = {chart_type: ''};
  comp.groupBys = [group];
  comp.queryGroupByOptions = [[]];
  comp.displayBarChart(group, 0);
  expect(group.chart_type).toBe('bar');
});

test('lookupGroupByMetricKey', () => {
  var metrics = {
    "groupby_0|foo": [{ value: 37, keys: ['moo'] }],
    "groupby_0|foo|bar": [{ value: 23, keys: ['moo', 'mar'] }],
    "groupby_1|car": [{ value: 9, keys: ['mis'] }],
  }
  var result = comp.lookupGroupByMetricKey(metrics, 0, true);
  expect(result).toBe("groupby_0|foo|bar");

  result = comp.lookupGroupByMetricKey(metrics, 0, false);
  expect(result).toBe("groupby_0|foo");
});

test('setupPieChart', () => {
  var options = {};
  var data = {};
  comp.setupPieChart(options, data, 'some title');
  expect(options).toStrictEqual({
      responsive: true,
      maintainAspectRatio: false,
      onResize: comp.debounceChartResize,
      plugins: {
        legend: {
          display: true,
          position: 'left',
          labels: {
            color: '#515151',
            padding: 12,
          },
        },
        title: {
          display: true,
          text: 'some title',
          color: '#515151',
        }
      }
    });
  expect(data).toStrictEqual({
      labels: [],
      datasets: [{
        backgroundColor: [
          'rgba(77, 201, 246, 1)',
          'rgba(246, 112, 25, 1)',
          'rgba(245, 55, 148, 1)',
          'rgba(83, 123, 196, 1)',
          'rgba(172, 194, 54, 1)',
          'rgba(22, 106, 143, 1)',
          'rgba(0, 169, 80, 1)',
          'rgba(88, 89, 91, 1)',
          'rgba(133, 73, 186, 1)',
          'rgba(235, 204, 52, 1)',
          "rgba(127, 127, 127, 1)",
        ],
        borderColor: 'rgba(255, 255, 255, 0.5)',
        data: [],
        label: 'Count',
      }],
    });
});

test('setupSankeyChart', () => {
  var options = {};
  var data = {};
  comp.setupSankeyChart(options, data, 'some title');
  expect(options).toStrictEqual({
      responsive: true,
      maintainAspectRatio: false,
      onResize: comp.debounceChartResize,
      plugins: {
        legend: {
          display: false,
        },
        title: {
          display: true,
          text: 'some title',
          color: '#515151',
        }
      }
    });
  expect(data.labels).toStrictEqual([]);
  expect(data.datasets[0].data).toStrictEqual([]);
  expect(data.datasets[0].label).toBe('Count');
  expect(data.datasets[0].color).toBe('black');
});

test('getSankeyColor', () => {
  var source = {};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('steelblue');

  var source = { parsed: { _custom: { foo: { bar: 100 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 91)).toBe('crimson');

  var source = { parsed: { _custom: { foo: { bar: 89 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('red');

  var source = { parsed: { _custom: { foo: { bar: 71 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('orangered');

  var source = { parsed: { _custom: { foo: { bar: 65 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('darkorange');

  var source = { parsed: { _custom: { foo: { bar: 54 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('orange');

  var source = { parsed: { _custom: { foo: { bar: 41 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('goldenrod');

  var source = { parsed: { _custom: { foo: { bar: 34 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('gold');

  var source = { parsed: { _custom: { foo: { bar: 26 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('yellow');

  var source = { parsed: { _custom: { foo: { bar: 21 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('yellowgreen');

  var source = { parsed: { _custom: { foo: { bar: 16 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('limegreen');

  var source = { parsed: { _custom: { foo: { bar: 12 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('green');

  var source = { parsed: { _custom: { foo: { bar: 6 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('aquamarine');

  var source = { parsed: { _custom: { foo: { bar: 5 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('cyan');

  var source = { parsed: { _custom: { foo: { bar: 4 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('darkturquoise');

  var source = { parsed: { _custom: { foo: { bar: 3 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('lightskyblue');

  var source = { parsed: { _custom: { foo: { bar: 2 }}}};
  expect(comp.getSankeyColor('foo', 'bar', source, 100)).toBe('royalblue');
});

test('applyLegendOption', () => {
  const group = {
    chart_options: {
      plugins: {
        legend: {
          display: true
        }
      }
    }
  };
  comp.queryGroupByOptions = [["bar"],["pie", "nolegend"]];
  comp.applyLegendOption(group, 1);
  expect(group.chart_options.plugins.legend.display).toBe(false);

  comp.queryGroupByOptions = [["bar"],["pie", "legend"]];
  comp.applyLegendOption(group, 1);
  expect(group.chart_options.plugins.legend.display).toBe(true);
});

test('buildGroupOptionRoute', () => {
  comp.query = "* | groupby -foo something | groupby something else";
  var route = comp.buildGroupOptionRoute(1, ["foo"], "bar");
  expect(route.query.q).toBe("* | groupby -foo something | groupby -bar something else");

  var route = comp.buildGroupOptionRoute(0, ["foo"], "bar");
  expect(route.query.q).toBe("* | groupby -bar something | groupby something else");
});

test('buildToggleLegendRoute', () => {
  var group = {
    chart_options: {
      plugins: {
        legend: {
          display: true
        }
      }
    }
  };
  comp.query = "* | groupby -pie -legend something | groupby something else";
  var route = comp.buildToggleLegendRoute(group, 0);
  expect(route.query.q).toBe("* | groupby -nolegend -pie something | groupby something else");

  var group = {
    chart_options: {
      plugins: {
        legend: {
          display: false
        }
      }
    }
  };
  comp.query = "* | groupby -pie -nolegend something | groupby something else";
  var route = comp.buildToggleLegendRoute(group, 0);
  expect(route.query.q).toBe("* | groupby -legend -pie something | groupby something else");
});

test('buildMaximizeRoute', () => {
  var group = {};
  comp.query = "* | groupby -pie something | groupby something else";
  var route = comp.buildMaximizeRoute(group, 0);
  expect(route.query.q).toBe("* | groupby -maximize -pie something | groupby something else");

  route = comp.buildNonMaximizedRoute(group, 0);
  expect(route.query.q).toBe("* | groupby -pie something | groupby something else");
});

test('buildGroupWithoutOptionsRoute', () => {
  comp.query = "* | groupby -maximize -pie something | groupby something else";
  var route = comp.buildGroupWithoutOptionsRoute(1);
  expect(route.query.q).toBe("* | groupby -maximize -pie something | groupby something else");

  var route = comp.buildGroupWithoutOptionsRoute(0);
  expect(route.query.q).toBe("* | groupby something | groupby something else");
});

test('isGroupSankeyCapable', () => {
  var group = {  };
  expect(comp.isGroupSankeyCapable(group)).toBe(false);

  var group = { fields: ['foo'] };
  expect(comp.isGroupSankeyCapable(group)).toBe(false);

  var group = { fields: ['foo', 'bar'] };
  expect(comp.isGroupSankeyCapable(group)).toBe(true);

  var group = { fields: ['foo', 'bar', 'car'] };
  expect(comp.isGroupSankeyCapable(group)).toBe(true);
});

test('getGroupByFieldStartIndex', () => {
  comp.aggregationActionsEnabled = false;
  expect(comp.getGroupByFieldStartIndex()).toBe(1);

  comp.aggregationActionsEnabled = true;
  expect(comp.getGroupByFieldStartIndex()).toBe(2);
});

test('obtainQueryDetails_blank', () => {
  comp.query = ""
  comp.obtainQueryDetails();
  expect(comp.queryName).toBe("");
  expect(comp.querySearch).toBe("");
  expect(comp.queryRemainder).toBe("");
  expect(comp.queryFilters).toStrictEqual([]);
  expect(comp.queryGroupBys).toStrictEqual([]);
  expect(comp.queryGroupByOptions).toStrictEqual([]);
  expect(comp.querySortBys).toStrictEqual([]);
});

test('obtainQueryDetails_queryOnly', () => {
  comp.query = "foo: bar AND x:1"
  comp.obtainQueryDetails();
  expect(comp.queryName).toBe("Custom");
  expect(comp.querySearch).toBe("foo: bar AND x:1");
  expect(comp.queryRemainder).toBe("");
  expect(comp.queryFilters).toStrictEqual(["foo: bar", "x:1"]);
  expect(comp.queryGroupBys).toStrictEqual([]);
  expect(comp.queryGroupByOptions).toStrictEqual([]);
  expect(comp.querySortBys).toStrictEqual([]);
});

test('obtainQueryDetails_queryGroupedOptionsTableSorted', () => {
  comp.query = "foo: bar AND x:1 | groupby -opt1 z | groupby -optB r^ | sortby y | table x y z"
  comp.obtainQueryDetails();
  expect(comp.queryName).toBe("Custom");
  expect(comp.querySearch).toBe("foo: bar AND x:1");
  expect(comp.queryRemainder).toBe("| groupby -opt1 z | groupby -optB r^ | sortby y | table x y z");
  expect(comp.queryFilters).toStrictEqual(["foo: bar", "x:1"]);
  expect(comp.queryGroupBys).toStrictEqual([["z"], ["r^"]]);
  expect(comp.queryGroupByOptions).toStrictEqual([["opt1"], ["optB"]]);
  expect(comp.querySortBys).toStrictEqual(["y"]);
  expect(comp.queryTableFields).toStrictEqual(["x", "y", "z"]);
});

test('obtainQueryDetails_queryGroupedFilterPipe', () => {
  comp.query = "foo: bar AND x:\"with | this\" | groupby z"
  comp.obtainQueryDetails();
  expect(comp.queryName).toBe("Custom");
  expect(comp.querySearch).toBe("foo: bar AND x:\"with | this\"");
  expect(comp.queryRemainder).toBe("| groupby z");
  expect(comp.queryFilters).toStrictEqual(["foo: bar", "x:\"with | this\""]);
  expect(comp.queryGroupBys).toStrictEqual([["z"]]);
  expect(comp.queryGroupByOptions).toStrictEqual([[]]);
  expect(comp.querySortBys).toStrictEqual([]);
});

test('obtainQueryDetails_trickyEscapeSequence', () => {
  comp.query = `process.working_directory:"C:\\\\Windows\\\\system32\\\\" | groupby host.name`;
  comp.obtainQueryDetails();
  expect(comp.queryName).toBe("Custom");
  expect(comp.querySearch).toBe(`process.working_directory:"C:\\\\Windows\\\\system32\\\\"`);
  expect(comp.queryRemainder).toBe("| groupby host.name");
  expect(comp.queryFilters).toStrictEqual([`process.working_directory:"C:\\\\Windows\\\\system32\\\\"`]);
  expect(comp.queryGroupBys).toStrictEqual([["host.name"]]);
  expect(comp.queryGroupByOptions).toStrictEqual([[]]);
  expect(comp.querySortBys).toStrictEqual([]);
});

test('obtainQueryDetails_complex', () => {
  comp.query = `process.working_directory:"C:\\\\Windows\\\\system32\\\\" OR (some:thing) | groupby host.name`;
  comp.obtainQueryDetails();
  expect(comp.queryName).toBe("Custom");
  expect(comp.querySearch).toBe(`process.working_directory:"C:\\\\Windows\\\\system32\\\\" OR (some:thing)`);
  expect(comp.queryRemainder).toBe("| groupby host.name");
  expect(comp.queryFilters).toStrictEqual([]);
  expect(comp.queryGroupBys).toStrictEqual([["host.name"]]);
  expect(comp.queryGroupByOptions).toStrictEqual([[]]);
  expect(comp.querySortBys).toStrictEqual([]);
});

test('query string filterToggles', () => {
  comp.$route = { path: "hunt", query: { socExcludeToggle: false } };
  comp.filterToggles = [{
    "enabled": true,
    "filter": "NOT _index:\"*:so-case*\"",
    "name": "caseExcludeToggle"
  },
  {
    "enabled": true,
    "filter": "NOT event.module:\"soc\"",
    "name": "socExcludeToggle"
  }];
  comp.parseUrlParameters();

  expect(comp.filterToggles[0].enabled).toBe(true);
  expect(comp.filterToggles[1].enabled).toBe(false);
});

test('buildCurrentRoute with filterToggles', () => {
  comp.category = "hunt";
  comp.query = "*";
  comp.filterToggles = [
    { name: "caseExcludeToggle", enabled: true },
    { name: "socExcludeToggle", enabled: false }
  ];
  const route = comp.buildCurrentRoute();
  expect(route.query.caseExcludeToggle).toBe(true);
  expect(route.query.socExcludeToggle).toBe(false);
});

test('buildGroupByRoute', () => {
  comp.query = "*"; // no groupBy clause results in hard coded response of 1
  let r = comp.buildGroupByRoute('x');
  expect(r.query.groupByGroup).toBe(1);

  comp.query = `* | groupby "log.level"`;
  r = comp.buildGroupByRoute('x');
  expect(r.query.groupByGroup).toBe(0);

  comp.query = `* | groupby "log.level" |GrOuPbY "field.groupBy" |   GROUPBY "@version"`;
  r = comp.buildGroupByRoute('x');
  expect(r.query.groupByGroup).toBe(2);
});

test('subMissing', () => {
  expect(comp.subMissing("")).toBe("");
  expect(comp.subMissing("foo")).toBe("foo");
  expect(comp.subMissing("Missing")).toBe("Missing");
  expect(comp.subMissing(comp.i18n.__missing__)).toBe("__missing__");
  expect(comp.subMissing(comp.i18n.__missing__ + " foo")).toBe(comp.i18n.__missing__ + " foo");
  expect(comp.subMissing(null)).toBe(null)
  expect(comp.subMissing(undefined)).toBe(undefined)
  expect(comp.subMissing(10)).toBe(10)
});

test('getRelativeTimeUnits', () => {
  comp.relativeTimeUnit = 10;
  expect(comp.getRelativeTimeUnits()).toBe(comp.i18n.seconds);

  comp.relativeTimeUnit = 20;
  expect(comp.getRelativeTimeUnits()).toBe(comp.i18n.minutes);

  comp.relativeTimeUnit = 30;
  expect(comp.getRelativeTimeUnits()).toBe(comp.i18n.hours);

  comp.relativeTimeUnit = 40;
  expect(comp.getRelativeTimeUnits()).toBe(comp.i18n.days);

  comp.relativeTimeUnit = 50;
  expect(comp.getRelativeTimeUnits()).toBe(comp.i18n.weeks);

  comp.relativeTimeUnit = 60;
  expect(comp.getRelativeTimeUnits()).toBe(comp.i18n.months);

  comp.relativeTimeUnit = -1;
  expect(comp.getRelativeTimeUnits()).toBe(comp.i18n.hours);
});

test('setRelativeTimeUnits', () => {
  for (let i = 0; i < comp.relativeTimeUnits.length; i++) {
    comp.setRelativeTimeUnits(comp.relativeTimeUnits[i].title);
    expect(comp.relativeTimeUnit).toBe(comp.relativeTimeUnits[i].value);
  }

  comp.setRelativeTimeUnits("foo");
  expect(comp.relativeTimeUnit).toBe(30);
});

test('relative query string', async () => {
  comp.$route = { path: "hunt", query: { rt: 24, rtu: 'hours' } };
  comp.parseUrlParameters();

  expect(comp.relativeTimeEnabled).toBe(true);
  expect(comp.relativeTimeUnit).toBe(30);
  expect(comp.relativeTimeValue).toBe(24);

  comp.$route = { path: "hunt", query: { rt: 10 } };
  comp.parseUrlParameters();

  expect(comp.relativeTimeEnabled).toBe(true);
  expect(comp.relativeTimeUnit).toBe(30);
  expect(comp.relativeTimeValue).toBe(10);

  comp.$route = { path: "hunt", query: { rt: 24, rtu: 'hours', t: '2021/07/03 01:01:57 PM - 2023/07/03 01:01:57 PM' } };
  const orig = comp.setupDateRangePicker;
  comp.setupDateRangePicker = jest.fn();

  comp.parseUrlParameters();
  await new Promise(resolve => setTimeout(resolve, 20)); // Let setTimeouts resolve

  expect(comp.relativeTimeEnabled).toBe(false);
  expect(comp.dateRange).toBe('2021/07/03 01:01:57 PM - 2023/07/03 01:01:57 PM');
  expect(comp.setupDateRangePicker).toHaveBeenCalled();

  comp.setupDateRangePicker = orig;
});

test('relative query string with capitalized months', () => {
  comp.$route = { path: "hunt", query: { rt: 3, rtu: 'Months' } };
  comp.parseUrlParameters();

  expect(comp.relativeTimeUnit).toBe(60);
  expect(comp.relativeTimeValue).toBe(3);
});

test('expand query string deep links to the alert', () => {
  comp.activeTabs = { 3: 'playbook' };
  comp.expandedEvents = ['stale'];
  comp.$route = { path: "alerts", query: { q: '_id:"abc"', tab: 'investigation', expand: 'abc|def' } };
  comp.parseUrlParameters();

  expect(comp.deepLinked).toBe(true);
  expect(comp.expandedEvents).toStrictEqual(['abc', 'def']);
  expect(comp.activeTabs).toStrictEqual({ 0: 'investigation' });

  comp.$route = { path: "alerts", query: { q: '_id:"abc"' } };
  comp.parseUrlParameters();

  expect(comp.deepLinked).toBe(true);
  expect(comp.expandedEvents).toStrictEqual(['abc', 'def']);
  expect(comp.activeTabs).toStrictEqual({ 0: 'investigation' });
});

test('expand query string without tab clears stale tabs', () => {
  comp.activeTabs = { 3: 'playbook' };
  comp.$route = { path: "alerts", query: { q: '_id:"abc"', expand: 'abc' } };
  comp.parseUrlParameters();

  expect(comp.expandedEvents).toStrictEqual(['abc']);
  expect(comp.activeTabs).toStrictEqual({});
});

test('tab query string without expand', () => {
  comp.$route = { path: "alerts", query: { tab: 'playbook' } };
  comp.parseUrlParameters();

  expect(comp.deepLinked).toBe(false);
  expect(comp.expandedEvents).toStrictEqual([]);
  expect(comp.activeTabs[0]).toBe('playbook');
});

test('navigateWithoutReload', () => {
  jest.useFakeTimers();
  comp.$router.replace = jest.fn();

  comp.navigateWithoutReload({ path: 'alerts' });
  expect(comp.disableRouteLoad).toBe(true);
  expect(comp.$router.length).toBe(1);
  expect(comp.$router[0]).toStrictEqual({ path: 'alerts' });
  expect(comp.$router.replace).not.toHaveBeenCalled();

  jest.runAllTimers();
  expect(comp.disableRouteLoad).toBe(false);

  comp.navigateWithoutReload({ path: 'hunt' }, true);
  expect(comp.disableRouteLoad).toBe(true);
  expect(comp.$router.replace).toHaveBeenCalledWith({ path: 'hunt' });
  expect(comp.$router.length).toBe(1);

  jest.runAllTimers();
  expect(comp.disableRouteLoad).toBe(false);
  jest.useRealTimers();
});

test('loadData on a reused component keeps a deep link expansion', async () => {
  resetPapi().mockPapi('get', { data: { events: [{ soc_id: 'abc', payload: {} }], metrics: {}, totalEvents: 1 } }, null);
  comp.populateChart = jest.fn();
  comp.populateEventTable = jest.fn();
  comp.syncDeepLinkedToggles = jest.fn();
  comp.loaded = true;
  comp.activeTabs = { 2: 'playbook' };
  comp.expandedEvents = ['stale'];
  comp.$route = { path: 'alerts', query: { q: '_id:"abc"', tab: 'investigation', expand: 'abc' } };

  await comp.loadData();

  expect(comp.expandedEvents).toStrictEqual(['abc']);
  expect(comp.activeTabs).toStrictEqual({ 0: 'investigation' });
  expect(comp.syncDeepLinkedToggles).toHaveBeenCalled();

  comp.$route = { path: 'alerts', query: { q: '_id:"abc"' } };

  await comp.loadData();

  expect(comp.expandedEvents).toStrictEqual([]);
  expect(comp.activeTabs).toStrictEqual({});
});

describe('syncDeepLinkedToggles', () => {
  const toggles = () => [
    { name: 'acknowledged', filter: 'event.acknowledged:true', enabled: false, exclusive: true },
    { name: 'escalated', filter: 'event.escalated:true', enabled: false, exclusive: true },
  ];

  beforeEach(() => {
    comp.category = 'alerts';
    comp.filterToggles = toggles();
    comp.expandedEvents = ['abc'];
    comp.deepLinked = true;
    comp.navigateWithoutReload = jest.fn();
  });

  test.each([
    { name: 'acknowledged', alert: { 'event.acknowledged': true }, ack: true, esc: false },
    { name: 'escalated', alert: { 'event.acknowledged': true, 'event.escalated': true }, ack: true, esc: true },
    { name: 'string values', alert: { 'event.acknowledged': 'true', 'event.escalated': 'false' }, ack: true, esc: false },
    { name: 'unacknowledged', alert: {}, ack: false, esc: false },
  ])('$name alert', ({ alert, ack, esc }) => {
    comp.filterToggles[0].enabled = !ack;
    comp.eventData = [{ soc_id: 'other', 'event.acknowledged': !ack }, { soc_id: 'abc', ...alert }];

    comp.syncDeepLinkedToggles();

    expect(comp.deepLinked).toBe(false);
    expect(comp.isFilterToggleEnabled('acknowledged')).toBe(ack);
    expect(comp.isFilterToggleEnabled('escalated')).toBe(esc);
    expect(comp.navigateWithoutReload).toHaveBeenCalledWith(expect.objectContaining({ path: 'alerts' }), true);
    expect(comp.navigateWithoutReload.mock.calls[0][0].query.acknowledged).toBe(ack);
  });

  test('alert not found leaves the toggles alone', () => {
    comp.filterToggles[0].enabled = true;
    comp.eventData = [{ soc_id: 'other' }];

    comp.syncDeepLinkedToggles();

    expect(comp.deepLinked).toBe(false);
    expect(comp.filterToggles).toStrictEqual([{ ...toggles()[0], enabled: true }, toggles()[1]]);
    expect(comp.navigateWithoutReload).not.toHaveBeenCalled();
  });

  test('not deep linked', () => {
    comp.deepLinked = false;
    comp.eventData = [{ soc_id: 'abc', 'event.acknowledged': true }];

    comp.syncDeepLinkedToggles();

    expect(comp.isFilterToggleEnabled('acknowledged')).toBe(false);
    expect(comp.navigateWithoutReload).not.toHaveBeenCalled();
  });

  test('custom exclusive toggles in any category follow the event', () => {
    comp.category = 'hunt';
    comp.filterToggles = [
      { name: 'custom', filter: 'event.foo:"bar baz"', enabled: false, exclusive: true },
      { name: 'other', filter: 'event.foo:qux', enabled: true, exclusive: true },
      { name: 'inclusive', filter: 'event.foo:qux', enabled: false, exclusive: false },
      { name: 'complex', filter: 'NOT event.foo:"bar baz"', enabled: true, exclusive: true },
    ];
    comp.eventData = [{ soc_id: 'abc', 'event.foo': 'bar baz' }];

    comp.syncDeepLinkedToggles();

    expect(comp.deepLinked).toBe(false);
    expect(comp.isFilterToggleEnabled('custom')).toBe(true);
    expect(comp.isFilterToggleEnabled('other')).toBe(false);
    expect(comp.isFilterToggleEnabled('inclusive')).toBe(false);
    expect(comp.isFilterToggleEnabled('complex')).toBe(true);
    expect(comp.navigateWithoutReload).toHaveBeenCalledWith(expect.any(Object), true);
  });
});

test.each([
  { filter: 'event.acknowledged:true', expected: { field: 'event.acknowledged', value: 'true' } },
  { filter: ' event.acknowledged : true ', expected: { field: 'event.acknowledged', value: 'true' } },
  { filter: 'rule.name:"A B"', expected: { field: 'rule.name', value: 'A B' } },
  { filter: '"event.module":"soc"', expected: { field: 'event.module', value: 'soc' } },
  { filter: 'rule.name:""', expected: { field: 'rule.name', value: '' } },
  { filter: 'NOT event.module:"soc"', expected: null },
  { filter: 'a:1 AND b:2', expected: null },
  { filter: 'a:1 b', expected: null },
  { filter: 'a:', expected: null },
  { filter: 'event.acknowledged', expected: null },
  { filter: '', expected: null },
  { filter: undefined, expected: null },
])('parseToggleFilter $filter', ({ filter, expected }) => {
  expect(comp.parseToggleFilter(filter)).toStrictEqual(expected);
});

test('autoRefresh query string', () => {
  comp.$route = { path: "hunt", query: { ar: 30 } };
  comp.parseUrlParameters();

  expect(comp.autoRefreshInterval).toBe(30);

  comp.$route = { path: "hunt", query: { ar: 1 } };
  comp.parseUrlParameters();

  expect(comp.autoRefreshInterval).toBe(0);

  comp.$route = { path: "hunt", query: {} };
  comp.parseUrlParameters();

  expect(comp.autoRefreshInterval).toBe(0);
});

test('isNumeric', () => {
  let table = [
    { value: '', expected: false },
    { value: 'foo', expected: false },
    { value: '1', expected: true },
    { value: '1.9', expected: true },
    { value: '3.1.4', expected: false },
    { value: '6,8', expected: false },
    { value: '-32', expected: true },
    { value: '-0.7', expected: true },
    { value: '-1.2.3', expected: false },
    { value: '1-1', expected: false },
    { value: '6.4-5', expected: false },
    { value: '--0', expected: false },
    { value: NaN, expected: false },
  ];

  for (let i = 0; i < table.length; i++) {
    expect(comp.isNumeric(table[i].value)).toBe(table[i].expected);
  }
});

test('buildFilterRoute', () => {
  let route = comp.buildFilterRoute('@version', '1', 'INCLUDE');
  expect(route.query).toEqual(expect.not.objectContaining({scalar: expect.anything()}));

  route = comp.buildFilterRoute('@version', '1', 'INCLUDE', false);
  expect(route.query).toEqual(expect.objectContaining({scalar: expect.anything()}));

  route = comp.buildFilterRoute('@version', '1', 'INCLUDE', true);
  expect(route.query).toEqual(expect.objectContaining({scalar: expect.anything()}));
});

test('huntBetween', () => {
  let table = [
    { inputs: [1, false, false, 10], expErr: '', expQuery: {"el": 100, "filterField": "", "filterMode": "INCLUDE", "filterValue": "{1 TO 10}", "gl": 10, "q": "", "rt": 24, "rtu": "hours", "scalar": "true", "z": "" }},
    { inputs: [1, true, false, 10], expErr: '', expQuery: { "el": 100, "filterField": "", "filterMode": "INCLUDE", "filterValue": "[1 TO 10}", "gl": 10, "q": "", "rt": 24, "rtu": "hours", "scalar": "true", "z": "" }},
    { inputs: [1, false, true, 10], expErr: '', expQuery: {"el": 100, "filterField": "", "filterMode": "INCLUDE", "filterValue": "{1 TO 10]", "gl": 10, "q": "", "rt": 24, "rtu": "hours", "scalar": "true", "z": "" }},
    { inputs: [1, true, true, 10], expErr: '', expQuery: { "el": 100, "filterField": "", "filterMode": "INCLUDE", "filterValue": "[1 TO 10]", "gl": 10, "q": "", "rt": 24, "rtu": "hours", "scalar": "true", "z": "" } },
    { inputs: [1, false, false, 0], expErr: comp.i18n.startEndOrderErr },
    { inputs: ['x', true, true, 'y'], expErr: comp.i18n.startEndNumericErr },
  ];

  for (let i = 0; i < table.length; i++) {
    [comp.betweenStart, comp.betweenStartEquals, comp.betweenEndEquals, comp.betweenEnd] = table[i].inputs;
    comp.$router = [];

    comp.huntBetween();

    expect(comp.betweenError).toBe(table[i].expErr);

    if (table[i].expQuery || comp.$router.length !== 0) {
      expect(comp.$router[0].query).toEqual(table[i].expQuery);
    }
  }
});

test('filterVisibleFields', () => {
  comp.eventFields = {
    ':module:dataset': ['a'],
    '::dataset': ['b'],
    ':module:': ['c'],
    'default': ['default'],
    ':X:Y': ['this', 'that', 'the_other'],
  };

  expect(comp.filterVisibleFields('module', 'module.dataset', [])).toEqual(['a']);
  expect(comp.filterVisibleFields('', 'module.dataset', [])).toEqual(['b']);
  expect(comp.filterVisibleFields('module', 'otherData', [])).toEqual(['c']);
  expect(comp.filterVisibleFields('A', 'B', [])).toEqual(['default']);
  // if a field begins with `so_XYZ.fields.`, the resulting fields should also begin with `so_XYZ.fields.`
  expect(comp.filterVisibleFields('X', '', ['so_whatever.timestamp'])).toEqual(['default']);
  expect(comp.filterVisibleFields('', 'Y', ['so_whatever.fields.timestamp'])).toEqual(['so_whatever.fields.default']);
  expect(comp.filterVisibleFields('X', 'Y', ['so_foobar.fields.message'])).toEqual(['so_foobar.fields.this', 'so_foobar.fields.that', 'so_foobar.fields.the_other']);
});

test('handleChartClick', () => {
  const orig = comp.toggleQuickAction;
  comp.toggleQuickAction = jest.fn();

  let metrics = { "groupby_2|MyField": [] };
  let groupIdx = 2;
  comp.queryGroupByOptions = [[], [], ["bar"]]


  const result = comp.populateGroupByTable(metrics, groupIdx);
  comp.groupBys[2].chart_options.onClick(null, [{ index: 0 }], { data: {labels: ['value']} });

  expect(result).toBe(true);
  expect(comp.toggleQuickAction).toHaveBeenCalledTimes(1);
  expect(comp.toggleQuickAction).toHaveBeenCalledWith(null, {}, 2, 'MyField', 'value');

  comp.toggleQuickAction = orig;
});

test('performAction', () => {
  const mock = jest.fn();
  comp.testFunc = mock;

  let action = { jsCall: 'nonExistentFunc' };

  let result = comp.performAction(undefined, action);

  expect(mock).toHaveBeenCalledTimes(0);
  expect(result).toBe(true); // true means allow the href property to navigate

  action.jsCall = 'testFunc';

  result = comp.performAction(undefined, action);

  expect(mock).toHaveBeenCalledTimes(1);
  expect(mock).toHaveBeenCalledWith(action);
  expect(result).toBe(false);

  delete comp.testFunc;
});

test('openAddToCaseDialog', () => {
  localStorage['settings.case.mruCases'] = `[{ "id": "1", "title": "Case 1" }, { "id": "2", "title": "Case 2" }]`;
  comp.$refs = {
    evidence: {
      resetValidation: jest.fn(),
    }
  };
  comp.openAddToCaseDialog();

  expect(comp.addToCaseDialogVisible).toBe(true);
  expect(comp.mruCases).toEqual([{ value: 'New Case', title: comp.i18n.createNewCase }, { value: { id: "1", title: 'Case 1' }, title: 'Case 1' }, { value: { id: "2", title: 'Case 2' }, title: 'Case 2' }]);
  expect(comp.selectedMruCase).toBe('New Case');
  expect(comp.$refs.evidence.resetValidation).toHaveBeenCalledTimes(1);
});

test('addToCase', () => {
  const origOpen = window.open;
  window.open = jest.fn();
  comp.$refs = {
    evidence: {
      validate: jest.fn(),
    }
  };
  comp.$refs.evidence.validate.mockReturnValue(true);

  comp.quickActionValue = 'test';
  comp.selectedMruCase = 'New Case';

  comp.addToCase(false);

  expect(window.open).toHaveBeenCalledTimes(1);
  expect(window.open).toHaveBeenCalledWith('https://example.com/#/case/create?type=evidence&value=test', '_self');
  expect(comp.addToCaseDialogVisible).toBe(false);

  comp.addToCase(true)

  expect(window.open).toHaveBeenCalledTimes(2);
  expect(window.open).toHaveBeenCalledWith('https://example.com/#/case/create?type=evidence&value=test', '_blank');
  expect(comp.addToCaseDialogVisible).toBe(false);

  comp.selectedMruCase = { id: '1', title: 'Case 1' };

  comp.addToCase(true);

  expect(window.open).toHaveBeenCalledTimes(3);
  expect(window.open).toHaveBeenCalledWith('https://example.com/#/case/1?type=evidence&value=test', '1');
  expect(comp.addToCaseDialogVisible).toBe(false);

  window.open = origOpen;
});

test('populateEventHeaders', () => {
  const defs = ["x", "y"];
  comp.populateEventHeaders(defs);
  expect(comp.eventHeaders).toStrictEqual([{title:'x', value:'x'},{title:'y', value: 'y'}]);

  comp.queryTableFields = ['b', 'c'];
  comp.populateEventHeaders(defs);
  expect(comp.eventHeaders).toStrictEqual([{ title: 'b', value: 'b' }, { title: 'c', value: 'c' }]);

  comp.queryTableFields = ['a', 'b', 'so_detection.isEnabled', 'c'];
  comp.populateEventHeaders(defs);
  expect(comp.eventHeaders).toStrictEqual([{ title: 'a', value: 'a' }, { title: 'b', value: 'b' }, { title: 'Enabled', value: 'so_detection.isEnabled' }, { title: 'c', value: 'c' }]);

  comp.category = 'detections';
  comp.populateEventHeaders(defs);
  expect(comp.eventHeaders).toStrictEqual([{ title: 'a', value: 'a' }, { title: 'b', value: 'b' }, { title: 'Enabled', value: 'so_detection.isEnabled'}, { title: 'Overrides', value: 'override_count' }, { title: 'c', value: 'c' }]);
});

test('repopulateEventHeaders', () => {
  comp.queryTableFields = ["b", "c"];
  comp.query = 'foo: bar| table old';
  expect(comp.$router.length).toBe(0);
  expect(comp.disableRouteLoad).toBe(false);
  comp.repopulateEventHeaders();
  expect(comp.disableRouteLoad).toBe(true);
  expect(comp.eventHeaders).toStrictEqual([{"title":"b", "value":"b"},{"title":"c", "value": "c"}]);
  expect(comp.query).toBe('foo: bar | table b c');
  expect(comp.$router.length).toBe(1);
});

test('toggleColumnHeader', () => {
  expect(comp.eventHeaders).toStrictEqual([]);
  comp.toggleColumnHeader('x');
  expect(comp.eventHeaders).toStrictEqual([{value:'x', title:'x'}]);
  comp.toggleColumnHeader('x');
  expect(comp.eventHeaders).toStrictEqual([]);
  comp.toggleColumnHeader('x');
  expect(comp.eventHeaders).toStrictEqual([{value:'x', title:'x'}]);
  comp.toggleColumnHeader('y');
  expect(comp.eventHeaders).toStrictEqual([{value:'x', title:'x'},{value:'y', title:'y'}]);
  comp.toggleColumnHeader('x');
  expect(comp.eventHeaders).toStrictEqual([{value:'y', title:'y'}]);
});

test('moveColumnHeader', () => {
  comp.moveColumnHeader('x', true);
  expect(comp.queryTableFields).toStrictEqual([]);

  comp.queryTableFields = ['x', 'y', 'z'];
  comp.moveColumnHeader('x', true);
  expect(comp.queryTableFields).toStrictEqual(['x', 'y', 'z']);

  comp.moveColumnHeader('x', false);
  expect(comp.queryTableFields).toStrictEqual(['y', 'x', 'z']);

  comp.moveColumnHeader('x', false);
  expect(comp.queryTableFields).toStrictEqual(['y', 'z', 'x']);

  // double check that repopulateEventHeaders was invoked
  expect(comp.eventHeaders).toStrictEqual([{"title":"y", "value":"y"},{"title":"z", "value":"z"},{"title":"x", "value": "x"}]);

  comp.moveColumnHeader('x', false);
  expect(comp.queryTableFields).toStrictEqual(['y', 'z', 'x']);

  comp.moveColumnHeader('x', true);
  expect(comp.queryTableFields).toStrictEqual(['y', 'x', 'z']);

  comp.moveColumnHeader('x', true);
  expect(comp.queryTableFields).toStrictEqual(['x', 'y', 'z']);

  // double check that repopulateEventHeaders was invoked
  expect(comp.eventHeaders).toStrictEqual([{"title":"x", "value":"x"},{"title":"y", "value":"y"},{"title":"z", "value": "z"}]);
});

test('updateBulkSelector', () => {
  const selected = { _isSelected: true };
  const unselected = { _isSelected: false };

  comp.totalEvents = 2;

  expect(comp.selectedCount).toBe(0);
  expect(comp.selectAllState).toBe(false);
  expect(comp.selectAllIndeterminate).toBe(false);

  comp.updateBulkSelector(selected);

  expect(comp.selectedCount).toBe(1);
  expect(comp.selectAllState).toBe(false);
  expect(comp.selectAllIndeterminate).toBe(true);

  comp.updateBulkSelector(selected);

  expect(comp.selectedCount).toBe(2);
  expect(comp.selectAllState).toBe(true);
  expect(comp.selectAllIndeterminate).toBe(false);

  comp.updateBulkSelector(unselected);

  expect(comp.selectedCount).toBe(1);
  expect(comp.selectAllState).toBe(false);
  expect(comp.selectAllIndeterminate).toBe(true);

  comp.updateBulkSelector(unselected);

  expect(comp.selectedCount).toBe(0);
  expect(comp.selectAllState).toBe(false);
  expect(comp.selectAllIndeterminate).toBe(false);
});

test('toggleSelectAll', () => {
  comp.totalEvents = 11;
  comp.eventData = [];
  comp.eventCurrentItems = [];

  for (let i = 0; i < comp.totalEvents; i++) {
    let obj = { _isSelected: i === 0 };
    comp.eventData.push(obj);
    if (comp.eventCurrentItems.length < 10) {
      comp.eventCurrentItems.push(obj);
    }
  }

  comp.selectAllState = 'indeterminate';
  comp.countSelected();

  expect(comp.selectedCount).toBe(1);
  expect(comp.isPageSelected()).toBe(false);

  // the comp has 11 eventData, the first 10 are in eventCurrentItems
  // eventData[0] is the only one selected

  // some selected => none selected
  comp.toggleSelectAll();

  expect(comp.selectAllState).toBe(false);
  expect(comp.selectAllIndeterminate).toBe(false);
  expect(comp.selectedCount).toBe(0);
  expect(comp.eventData[0]._isSelected).toBe(false);
  comp.countSelected();
  expect(comp.selectedCount).toBe(0);
  expect(comp.isPageSelected()).toBe(false);

  // none selected => page selected
  comp.toggleSelectAll();

  expect(comp.selectAllState).toBe(false);
  expect(comp.selectAllIndeterminate).toBe(true);
  expect(comp.selectedCount).toBe(10);
  expect(comp.eventData[10]._isSelected).toBe(false);
  comp.countSelected();
  expect(comp.selectedCount).toBe(10);
  expect(comp.isPageSelected()).toBe(true);

  // page selected => all selected
  comp.selectAllEvents(true, true);

  expect(comp.selectAllState).toBe(true);
  expect(comp.selectAllIndeterminate).toBe(false);
  expect(comp.selectedCount).toBe(11);
  expect(comp.eventData[10]._isSelected).toBe(true);
  comp.countSelected();
  expect(comp.selectedCount).toBe(11);
  expect(comp.isPageSelected()).toBe(true);

  // all selected => none selected
  comp.toggleSelectAll();

  expect(comp.selectAllState).toBe(false);
  expect(comp.selectAllIndeterminate).toBe(false);
  expect(comp.selectedCount).toBe(0);
  comp.countSelected();
  expect(comp.selectedCount).toBe(0);
  expect(comp.isPageSelected()).toBe(false);
});

test('bulkAction - delete - pre-confirm', async () => {
  comp.selectedAction = 'delete';
  comp.selectedCount = 2;

  await comp.bulkAction();

  expect(comp.showBulkDeleteConfirmDialog).toBe(true);
  expect(comp.selectedCount).toBe(2);
  expect(comp.$root.tip).toBe(false);
});

test('bulkAction - enable', async () => {
  comp.selectedAction = 'enable';
  comp.selectedCount = 2;
  comp.selectAllIndeterminate = true;
  comp.eventData = [{ _isSelected: true, soc_id: "1" }, { _isSelected: false, soc_id: "2" }, { _isSelected: true, soc_id: "3" }];
  comp.hunt = jest.fn();
  const mock = resetPapi().mockPapi('post', { data: { count: 2 }, }, null);

  await comp.bulkAction(true);

  expect(comp.showBulkDeleteConfirmDialog).toBe(false);
  expect(comp.selectAllState).toBe(false);
  expect(comp.selectedCount).toBe(0);
  expect(mock).toHaveBeenCalledTimes(1);
  expect(mock).toHaveBeenCalledWith('detection/bulk/enable', { ids: ["1", "3"] });
  expect(comp.hunt).toHaveBeenCalledTimes(1);
  expect(comp.hunt).toHaveBeenCalledWith(false);
  expect(comp.$root.tip).toBe(true);
  expect(comp.$root.tipMessage).toBe('Updating 2 detections. This may take awhile.');
});

test('bulkAction - disable', async () => {
  comp.selectedAction = 'disable';
  comp.selectedCount = 2;
  comp.selectAllIndeterminate = true;
  comp.eventData = [{ _isSelected: true, soc_id: "1" }, { _isSelected: false, soc_id: "2" }, { _isSelected: true, soc_id: "3" }];
  comp.hunt = jest.fn();
  const mock = resetPapi().mockPapi('post', { data: { count: 2 } }, null);

  await comp.bulkAction(true);

  expect(comp.showBulkDeleteConfirmDialog).toBe(false);
  expect(comp.selectAllState).toBe(false);
  expect(comp.selectedCount).toBe(0);
  expect(mock).toHaveBeenCalledTimes(1);
  expect(mock).toHaveBeenCalledWith('detection/bulk/disable', { ids: ["1", "3"] });
  expect(comp.hunt).toHaveBeenCalledTimes(1);
  expect(comp.hunt).toHaveBeenCalledWith(false);
  expect(comp.$root.tip).toBe(true);
  expect(comp.$root.tipMessage).toBe('Updating 2 detections. This may take awhile.');
});

test('bulkAction - delete - confirm - success', async () => {
  comp.selectedAction = 'delete';
  comp.showBulkDeleteConfirmDialog = true;
  comp.selectedCount = 2;
  comp.selectAllIndeterminate = true;
  comp.eventData = [{ _isSelected: true, soc_id: "1" }, { _isSelected: false, soc_id: "2" }, { _isSelected: true, soc_id: "3" }];
  comp.hunt = jest.fn();
  const mock = resetPapi().mockPapi('post', { data: { count: 2 } }, null);

  await comp.bulkAction(true);

  expect(comp.showBulkDeleteConfirmDialog).toBe(false);
  expect(comp.selectAllState).toBe(false);
  expect(comp.selectedCount).toBe(0);
  expect(mock).toHaveBeenCalledTimes(1);
  expect(mock).toHaveBeenCalledWith('detection/bulk/delete', { ids: ["1", "3"] });
  expect(comp.hunt).toHaveBeenCalledTimes(1);
  expect(comp.hunt).toHaveBeenCalledWith(false);
  expect(comp.$root.tip).toBe(true);
  expect(comp.$root.tipMessage).toBe('Deleting 2 detections. This may take awhile.');
});

test('bulkAction - delete - confirm - failure', async () => {
  comp.selectedAction = 'delete';
  comp.showBulkDeleteConfirmDialog = true;
  comp.selectedCount = 2;
  comp.selectAllIndeterminate = true;
  comp.eventData = [{ _isSelected: true, soc_id: "1" }, { _isSelected: false, soc_id: "2" }, { _isSelected: true, soc_id: "3" }];
  const err = { response: { data: "ERROR_BULK_COMMUNITY" } }
  const mock = resetPapi().mockPapi('post', null, err);

  await comp.bulkAction(true);

  expect(comp.showBulkDeleteConfirmDialog).toBe(false);
  expect(comp.selectAllState).toBe(false);
  expect(comp.selectAllIndeterminate).toBe(true);
  expect(comp.selectedCount).toBe(2);
  expect(mock).toHaveBeenCalledTimes(1);
  expect(mock).toHaveBeenCalledWith('detection/bulk/delete', { ids: ["1", "3"] });
  expect(comp.$root.error).toBe(true);
  expect(comp.$root.errorMessage).toBe(comp.i18n.ERROR_BULK_COMMUNITY);
});

test('reconstructQuery', () => {
  comp.query = "bar: 'hi' | groupby x"
  comp.obtainQueryDetails();
  comp.reconstructQuery();
  comp.querySearch = "foo: 1"

  // Advanced mode and showFullQuery false so should reconstruct query using new custom filter
  comp.advanced = true;
  comp.showFullQuery = false;
  comp.$router.resolve = jest.fn();
  comp.$router.resolve.mockReturnValueOnce({ fullPath: 'A' });
  comp.$router.resolve.mockReturnValueOnce({ fullPath: 'B' });
  comp.queryModified();
  expect(comp.query).toBe("foo: 1 | groupby x");

  expect(comp.$router.resolve).toHaveBeenCalledTimes(2);
});

test('queryModified', () => {
  comp.$root.loading = true; // prevent any notification logic from running
  comp.query = "bar: 'hi' | groupby x"
  comp.obtainQueryDetails();
  comp.querySearch = "foo: 1"

  // Basic mode, should not reconstruct query
  comp.queryModified();
  expect(comp.query).toBe("bar: 'hi' | groupby x");

  // Advanced mode, but showFullQuery is true so should not reconstruct query
  comp.advanced = true;
  comp.showFullQuery = true;
  comp.queryModified();
  expect(comp.query).toBe("bar: 'hi' | groupby x");

  // Advanced mode and showFullQuery false so should reconstruct query using new custom filter
  comp.advanced = true;
  comp.showFullQuery = false;
  comp.queryModified();
  expect(comp.query).toBe("foo: 1 | groupby x");
});

test('getDisplayedQueryVar', () => {
  expect(comp.getDisplayedQueryVar()).toBe('queryName');

  comp.advanced = true;
  comp.showFullQuery = true;
  expect(comp.getDisplayedQueryVar()).toBe('query');

  comp.advanced = true;
  comp.showFullQuery = false;
  expect(comp.getDisplayedQueryVar()).toBe('querySearch');
});

test('ackTaskReport - ignores untracked task', () => {
  comp.runningAckTasks = ['task-a'];
  comp.$root.info = false;
  comp.$root.error = false;

  comp.ackTaskReport({ taskIds: ['task-b'], success: true, updated: 5, errors: [] });

  expect(comp.$root.info).toBe(false);
  expect(comp.$root.error).toBe(false);
  expect(comp.runningAckTasks).toEqual(['task-a']);
});

test('ackTaskReport - success shows count and removes task', () => {
  comp.runningAckTasks = ['task-a', 'task-b'];

  comp.ackTaskReport({ taskIds: ['task-a'], success: true, updated: 1234, errors: [] });

  expect(comp.$root.tip).toBe(true);
  expect(comp.$root.tipMessage).toBe('Successfully acknowledged 1,234 alerts.');
  expect(comp.runningAckTasks).toEqual(['task-b']);
});

test('ackTaskReport - failure shows error breakdown and removes task', () => {
  comp.runningAckTasks = ['task-a'];

  comp.ackTaskReport({ taskIds: ['task-a'], success: false, updated: 0, errors: ['boom', 'kaboom'] });

  expect(comp.$root.error).toBe(true);
  expect(comp.$root.errorMessage).toBe('Error acknowledging alerts: boom; kaboom');
  expect(comp.runningAckTasks).toEqual([]);
});

test('ackTaskReport - multi-host clears every tracked id with one banner', () => {
  comp.runningAckTasks = ['nodeA:1', 'nodeB:7', 'other'];

  comp.ackTaskReport({ taskIds: ['nodeA:1', 'nodeB:7'], success: true, updated: 1200, errors: [] });

  expect(comp.$root.tip).toBe(true);
  expect(comp.$root.tipMessage).toBe('Successfully acknowledged 1,200 alerts.');
  expect(comp.runningAckTasks).toEqual(['other']);
});

test('unackTaskReport - success shows revert wording and removes task', () => {
  comp.runningAckTasks = ['task-a', 'task-b'];

  comp.unackTaskReport({ taskIds: ['task-a'], success: true, updated: 1234, errors: [] });

  expect(comp.$root.tip).toBe(true);
  expect(comp.$root.tipMessage).toBe('Reverted acknowledgment on 1,234 alerts.');
  expect(comp.runningAckTasks).toEqual(['task-b']);
});

test('unackTaskReport - failure shows revert error and removes task', () => {
  comp.runningAckTasks = ['task-a'];

  comp.unackTaskReport({ taskIds: ['task-a'], success: false, updated: 0, errors: ['boom', 'kaboom'] });

  expect(comp.$root.error).toBe(true);
  expect(comp.$root.errorMessage).toBe('Error reverting acknowledgment on alerts: boom; kaboom');
  expect(comp.runningAckTasks).toEqual([]);
});

test('unackTaskReport - ignores untracked task', () => {
  comp.runningAckTasks = ['task-a'];
  comp.$root.tip = false;
  comp.$root.error = false;

  comp.unackTaskReport({ taskIds: ['task-b'], success: true, updated: 5, errors: [] });

  expect(comp.$root.tip).toBe(false);
  expect(comp.$root.error).toBe(false);
  expect(comp.runningAckTasks).toEqual(['task-a']);
});

test('bulkUpdateReport - error', () => {
  let stats = {
    error: 1,
  };

  comp.bulkUpdateReport(stats)

  expect(comp.$root.error).toBe(true);
  expect(comp.$root.errorMessage).toBe('1 error(s) arose during a bulk operation. Please check the SOC logs for more information.');
});

test('bulkUpdateReport - update success', () => {
  let stats = {
    time: 10,
    filtered: 0,
    verb: 'update',
    modified: 2,
    total: 2,
  };

  comp.bulkUpdateReport(stats)

  expect(comp.$root.info).toBe(true);
  expect(comp.$root.infoMessage).toBe('Bulk update successfully updated 2 of 2 events. (10s)');
});

test('bulkUpdateReport - delete success', () => {
  let stats = {
    time: 1000,
    filtered: 0,
    verb: 'delete',
    modified: 200,
    total: 200,
  };

  comp.bulkUpdateReport(stats)

  expect(comp.$root.info).toBe(true);
  expect(comp.$root.infoMessage).toBe('Bulk delete successfully deleted 200 of 200 events. (16m 40s)');
});

test('bulkUpdateReport - filtered success', () => {
  let stats = {
    time: 200,
    filtered: 1,
    verb: 'update',
    modified: 20,
    total: 20,
  };

  comp.bulkUpdateReport(stats)

  expect(comp.$root.warning).toBe(true);
  expect(comp.$root.warningMessage).toBe('Bulk update successfully updated 20 of 20 events. However, the statuses of 1 of the updated detections are controlled by the current regex filter settings and were reverted. <a href="/#/config?s=soc.config.server.modules.suricataengine" data-aid="warning_bulk_update_configure_filters">Click here to configure those filters.</a> (3m 20s)'
);
});

test('toggleQuickAction - Tune Detection, Yara => Source Tab, Other Engines => Tuning Tab', async () => {
  comp.category = 'alerts';
  comp.escalationMenuVisible = comp.quickActionVisible = false;
  let event = { "rule.uuid": 'id' }
  let det = { id: 'onionId', engine: 'elastalert' };

  resetPapi().mockPapi('get', { data: det }, null);

  await comp.toggleQuickAction({}, event, -1, null, null);
  await new Promise(resolve => setTimeout(resolve, 0)); // Let promises resolve
  expect(comp.quickActionDetId).toBe('onionId');
  expect(comp.tuneDetectionTabTarget).toBe('tuning');
  expect(comp.highlightedDetection)

  resetPapi().mockPapi('get', { data: { id: 'onionId', engine: 'suricata' } }, null);
  comp.highlightedAlertInfo = comp.highlightedDetection = null;

  await comp.toggleQuickAction({}, event, -1, null, null);
  await new Promise(resolve => setTimeout(resolve, 0)); // Let promises resolve
  expect(comp.quickActionDetId).toBe('onionId');
  expect(comp.tuneDetectionTabTarget).toBe('tuning');

  resetPapi().mockPapi('get', { data: { id: 'onionId', engine: 'strelka' } }, null);
  comp.highlightedAlertInfo = comp.highlightedDetection = null;

  await comp.toggleQuickAction({}, event, -1, null, null);
  await new Promise(resolve => setTimeout(resolve, 0)); // Let promises resolve
  expect(comp.quickActionDetId).toBe('onionId');
  expect(comp.tuneDetectionTabTarget).toBe('source');
});

test('buildDetectionEngineHuntQuery', () => {
  comp.detectionEngineStatusQueries = {
    elastalert: {
      default: 'default',
      IntegrityFailure: 'IntegrityFailure',
    },
    suricata: {
      default: 'default',
      Healthy: 'Healthy',
    },
    strelka: {
      SyncFailure: 'SyncFailure',
    }
  };
  comp.$root.statusByGridId[''] = {
    detections: {
      elastalert: {
        syncFailure: 1,
      },
      suricata: {}, // Healthy
      strelka: {
        syncing: 1,
      },
    }
  };

  // miss, fallback to default
  let query = comp.buildDetectionEngineHuntQuery('elastalert');
  expect(query).toBe('default');

  // hit
  query = comp.buildDetectionEngineHuntQuery('suricata');
  expect(query).toBe('Healthy');

  // miss, no default specified, fallback to simple query
  query = comp.buildDetectionEngineHuntQuery('strelka');
  expect(query).toBe(`tags:so-soc AND strelka | groupby log.level | groupby event.action | groupby soc.fields.error`);
});

test('hunt links carry the range in the chosen zone, not the browser zone', () => {
  // Browser in US/Eastern at 11:34 local, which is 16:34 UTC.
  moment.tz.setDefault('America/New_York');
  jest.useFakeTimers().setSystemTime(new Date('2026-12-16T16:34:00.000Z'));
  comp.zone = 'Asia/Tokyo';
  comp.buildDetectionEngineHuntQuery = jest.fn().mockReturnValue('engine query');
  const event = { '@timestamp': '2026-12-16T16:00:00.000Z' };

  const engineLink = comp.buildDetectionEngineHuntLink('suricata');
  const eventLink = comp.buildHuntQuestionParams({ oqlQuery: 'q1' }, event);
  const rangeLink = comp.buildHuntQuestionParams({ oqlQuery: 'q2', range: '-15m' }, event);
  jest.useRealTimers();
  moment.tz.setDefault('UTC');

  expect(engineLink).toStrictEqual({ name: 'hunt', query: {
    q: 'engine query', t: '2026/12/17 12:34:00 AM - 2026/12/17 01:34:00 AM', z: 'Asia/Tokyo',
    socExcludeToggle: false, detectionsExcludeToggle: false,
  }});
  expect(comp.buildDetectionEngineHuntQuery).toHaveBeenCalledWith('suricata');
  expect(eventLink).toStrictEqual({ name: 'hunt', query: {
    q: 'q1', t: '2026/12/17 12:59:59 AM - 2026/12/17 01:00:01 AM', z: 'Asia/Tokyo',
  }});
  expect(rangeLink).toStrictEqual({ name: 'hunt', query: {
    q: 'q2', t: '2026/12/17 12:45:00 AM - 2026/12/17 01:00:00 AM', z: 'Asia/Tokyo',
  }});
});

test('zoneChanged saves the zone and rebuilds the date picker so its presets follow', () => {
  comp.setupDateRangePicker = jest.fn();
  comp.zone = 'Asia/Tokyo';
  comp.zoneChanged();
  expect(comp.$root.getZone()).toBe('Asia/Tokyo');
  expect(comp.setupDateRangePicker).toHaveBeenCalledTimes(1);
  localStorage.removeItem('timezone');
});

test('lookupFieldValue', () => {
  const record = {
    'so_foobar.fields.that': 'bar',
    'this': 10,
    'that': 'foo',
    'so_foobar.fields.message': 100,
  };

  expect(comp.lookupFieldValue(record, 'this')).toBe(10);
  expect(comp.lookupFieldValue(record, 'that')).toBe('foo');
  expect(comp.lookupFieldValue(record, 'message')).toBe(100);
});

test('debounceChartResize', () => {
  const chart = {
    options: {
      responsive: true
    }
  };
  comp.chartResizeTracker = {};

  // Initial call
  comp.debounceChartResize(chart, { width: 100 });
  expect(comp.chartResizeTracker[chart].length).toBe(1);
  expect(comp.chartResizeTracker[chart][0].size.width).toBe(100);

  // Second call with same size
  comp.debounceChartResize(chart, { width: 100 });
  expect(comp.chartResizeTracker[chart].length).toBe(2);

  // Simulate flapping
  for (let i = 0; i < 20; i++) {
    comp.debounceChartResize(chart, { width: 100 + (i % 2 === 0 ? 1 : -1) });
  }
  expect(chart.options.responsive).toBe(false);
});

test('debounceChartResize - no flapping', () => {
  const chart = {
    options: {
      responsive: true
    }
  };
  comp.chartResizeTracker = {};

  // Initial call
  comp.debounceChartResize(chart, { width: 100 });
  expect(comp.chartResizeTracker[chart].length).toBe(1);
  expect(comp.chartResizeTracker[chart][0].size.width).toBe(100);
  expect(chart.options.responsive).toBe(true);

  comp.debounceChartResize(chart, { width: 101 });
  expect(chart.options.responsive).toBe(true);

  comp.debounceChartResize(chart, { width: 101 });
  expect(chart.options.responsive).toBe(true);

  comp.debounceChartResize(chart, { width: 151 });
  expect(comp.chartResizeTracker[chart].length).toBe(4);
  expect(chart.options.responsive).toBe(true);
});

test('sortByAssessment ranks likely malicious highest and untriaged lowest', () => {
  const ranked = [10, comp.i18n.__missing__, 90, 0, 75, 50].sort((a, b) => comp.sortByAssessment(a, b));
  expect(ranked.slice(3)).toEqual([10, 50, 90]);
  expect(comp.sortByAssessment(50, 50)).toBe(0);
  expect(comp.sortByAssessment(comp.i18n.__missing__, 10)).toBeLessThan(0);
  expect(comp.sortByAssessment('90', '50')).toBeGreaterThan(0);
});

test('assessmentChip', () => {
  expect(comp.assessmentChip({ 'event.so_alerttriage.assessment': 90 })).toEqual({ label: 'Likely Malicious', color: 'error' });
  expect(comp.assessmentChip({ 'event.so_alerttriage.assessment': 50 })).toEqual({ label: 'Needs Review', color: 'warning' });
  expect(comp.assessmentChip({ 'event.so_alerttriage.assessment': 10 })).toEqual({ label: 'Likely Benign', color: 'success' });
  expect(comp.assessmentChip({ 'event.so_alerttriage.assessment': comp.i18n.__missing__ })).toBeNull();
  expect(comp.assessmentChip({})).toBeNull();
});

test('isAssessmentAvailable', () => {
  const item = { 'event.so_alerttriage.assessment': 90, 'rule.name': 'A' };
  expect(comp.isAssessmentAvailable('event.so_alerttriage.assessment', item)).toBe(true);
  expect(comp.isAssessmentAvailable('rule.name', item)).toBe(false);
  expect(comp.isAssessmentAvailable('event.so_alerttriage.assessment', { 'event.so_alerttriage.assessment': comp.i18n.__missing__ })).toBe(false);
  expect(comp.isAssessmentAvailable('event.so_alerttriage.assessment', {})).toBe(false);
});

test('sortBySeverity', () => {
  const tests = [
    { A: 'CRITICAL', B: 'CRITICAL', expected: 0 },
    { A: 'critical', B: 'high', expected: 1 },
    { A: 'critical', B: 'medium', expected: 2 },
    { A: 'critical', B: 'low', expected: 3 },
    { A: 'critical', B: 'informational', expected: 4 },
    { A: 'critical', B: 'unknown', expected: 5 },
    { A: 'critical', B: 'foobar', expected: 6 },

    { A: 'high', B: 'high', expected: 0 },
    { A: 'high', B: 'medium', expected: 1 },
    { A: 'high', B: 'low', expected: 2 },
    { A: 'high', B: 'informational', expected: 3 },
    { A: 'high', B: 'unknown', expected: 4 },
    { A: 'high', B: 'foobar', expected: 5 },

    { A: 'medium', B: 'medium', expected: 0 },
    { A: 'medium', B: 'low', expected: 1 },
    { A: 'medium', B: 'informational', expected: 2 },
    { A: 'medium', B: 'unknown', expected: 3 },
    { A: 'medium', B: 'foobar', expected: 4 },

    { A: 'low', B: 'low', expected: 0 },
    { A: 'low', B: 'informational', expected: 1 },
    { A: 'low', B: 'unknown', expected: 2},
    { A: 'low', B: 'foobar', expected: 3 },

    { A: 'unknown', B: 'unknown', expected: 0 },
    { A: 'unknown', B: 'foobar', expected: 1 },

    { A: 'foobar', B: 'asdf', expected: 0 },
    { A: 'foobar', B: 'unknown', expected: -1 },
    { A: 'foobar', B: 'informational', expected: -2 },
    { A: 'foobar', B: 'low', expected: -3 },
    { A: 'foobar', B: 'medium', expected: -4 },
    { A: 'foobar', B: 'high', expected: -5 },
    { A: 'foobar', B: 'critical', expected: -6 },

    { A: 'critical', B: 'critical', expected: 0 },
    { A: 'high', B: 'critical', expected: -1 },
    { A: 'medium', B: 'critical', expected: -2 },
    { A: 'low', B: 'critical', expected: -3 },
    { A: 'informational', B: 'critical', expected: -4 },
    { A: 'unknown', B: 'critical', expected: -5 },
    { A: 'foobar', B: 'critical', expected: -6 },

    { A: 'high', B: 'high', expected: 0 },
    { A: 'medium', B: 'high', expected: -1 },
    { A: 'low', B: 'high', expected: -2 },
    { A: 'informational', B: 'high', expected: -3 },
    { A: 'unknown', B: 'high', expected: -4 },
    { A: 'foobar', B: 'high', expected: -5 },

    { A: 'medium', B: 'medium', expected: 0 },
    { A: 'low', B: 'medium', expected: -1 },
    { A: 'informational', B: 'medium', expected: -2 },
    { A: 'unknown', B: 'medium', expected: -3 },
    { A: 'foobar', B: 'medium', expected: -4 },

    { A: 'low', B: 'low', expected: 0 },
    { A: 'informational', B: 'low', expected: -1 },
    { A: 'unknown', B: 'low', expected: -2},
    { A: 'foobar', B: 'low', expected: -3 },

    { A: 'unknown', B: 'unknown', expected: 0 },
    { A: 'foobar', B: 'unknown', expected: -1 },

    { A: 'asdf', B: 'foobar', expected: 0 },
    { A: 'unknown', B: 'foobar', expected: 1 },
    { A: 'informational', B: 'foobar', expected: 2 },
    { A: 'low', B: 'foobar', expected: 3 },
    { A: 'medium', B: 'foobar', expected: 4 },
    { A: 'high', B: 'foobar', expected: 5 },
    { A: 'critical', B: 'foobar', expected: 6 },

    { A: 6, B: 10, expected: 0 },
  ];

  tests.forEach(({ A, B, expected }) => {
    const result = comp.sortBySeverity(A, B);
    expect(result).toBe(expected);
  });
});

test('countDrilldown', () => {
  comp.filterRouteDrilldown = null;

  let event = {};
  event.count = 10;

  comp.countDrilldown(event);
  expect(comp.$router.length).toBe(0);
  expect(comp.filterRouteDrilldown).toBe(null);

  event.a = 'a';

  let expected = {
    path: '',
    query: {
      el: 100,
      filterField: 'a',
      filterMode: 'DRILLDOWN',
      filterValue: 'a',
      gl: 10,
      q: '',
      rt: 24,
      rtu: 'hours',
      z: ''
    }
  };

  comp.countDrilldown(event);
  expect(comp.$router.length).toBe(1);
  expect(comp.filterRouteDrilldown).toEqual(expected);
  expect(comp.$router[0]).toStrictEqual(expected);

  comp.$router = [];
  comp.filterRouteDrilldown = null;

  event.b = 'b';

  comp.countDrilldown(event);
  expect(comp.$router.length).toBe(0);
  expect(comp.filterRouteDrilldown).toBe(null);

  event = {};
  event.count = 10;
  event["rule.name"] = 'rule_name';
  event["event.module"] = 'event_module';
  event["event.severity_label"] = 'event_severity_label';
  event["rule.uuid"] = 'rule_uuid';

  expected = {
    path: "",
    query: {
      el: 100,
      filterField: "rule.name",
      filterMode: "DRILLDOWN",
      filterValue: "rule_name",
      gl: 10,
      q: "",
      rt: 24,
      rtu: "hours",
      z: ""
    }
  };

  comp.countDrilldown(event);
  expect(comp.$router.length).toBe(1);
  expect(comp.filterRouteDrilldown).toEqual(expected);

  comp.$router = [];
  comp.filterRouteDrilldown = null;

  event.a = 10;

  comp.countDrilldown(event);
  expect(comp.$router.length).toBe(0);
  expect(comp.filterRouteDrilldown).toBe(null);
});

test('extractSocValues', () => {
  let obj = {
    payload: {
      a: 1,
      b: 2,
      c: 3,
    },
    id: 'abc',
    score: 0.947,
    type: 'type',
    timestamp: 'now',
    source: 'network',
  };

  const expected = {
    a: 1,
    b: 2,
    c: 3,
    soc_id: 'abc',
    soc_score: 0.947,
    soc_type: 'type',
    soc_timestamp: 'now',
    soc_source: 'network',
  };

  let actual = comp.extractSocValues(obj);

  expect(actual).toStrictEqual(expected);
});

test('getEventField', () => {
  let event = {
    a: 1,
    timestamp: 'now',
    'event_data.a': 2,
    'event_data.b': 3,
  };

  const a = comp.getEventField(event, 'a');
  const eventdataA = comp.getEventField(event, 'event_data.a');
  const b = comp.getEventField(event, 'b');
  const timestamp = comp.getEventField(event, 'timestamp');

  expect(a).toBe(1);
  expect(eventdataA).toBe(2);
  expect(b).toBe('');
  expect(timestamp).toBe('now');
});

test('buildQuestionRange', () => {
  const event = {
    '@timestamp': '2023-10-01T12:00:00Z',
  };

  comp.zone = 'America/Denver';

  let range = comp.buildQuestionRange(event, '+/-30d');
  expect(range).toBe('2023/09/01 06:00:00 AM - 2023/10/31 06:00:00 AM');

  range = comp.buildQuestionRange(event, '-15m');
  expect(range).toBe('2023/10/01 05:45:00 AM - 2023/10/01 06:00:00 AM');

  range = comp.buildQuestionRange(event, '2h');
  expect(range).toBe('2023/10/01 06:00:00 AM - 2023/10/01 08:00:00 AM');

  range = comp.buildQuestionRange(event, '+/-60s');
  expect(range).toBe('2023/10/01 05:59:00 AM - 2023/10/01 06:01:00 AM');

  range = comp.buildQuestionRange(event, '-1w');
  expect(range).toBe('2023/09/24 06:00:00 AM - 2023/10/01 06:00:00 AM');

  // y is a fixed 365 days to mirror the server, so a leap day shifts the edge
  range = comp.buildQuestionRange(event, '+/-1y');
  expect(range).toBe('2022/10/01 06:00:00 AM - 2024/09/30 06:00:00 AM');

  range = comp.buildQuestionRange(event, '');
  expect(range).toBe('');

  range = comp.buildQuestionRange(event, 'X');
  expect(range).toBe('');

  range = comp.buildQuestionRange(event, '10p');
  expect(range).toBe('');
});

test('fetchNewestEvent', async () => {
  const eventSearch = mockPapi('get', { data: { events: [{ id: '100', payload: { a: 1, b: "2", c: true } }] } });
  
  comp.filterToggles = [
    {
      name: 'acknowledged',
      enabled: false,
    },
    {
      name: 'escalated',
      enabled: false,
    },
  ];
  comp.queryBaseFilter = 'tags:alert';
  comp.dateRange = 'x - y';
  comp.zone = 'zone';

  var item = {
    a: 1,
    b: "2",
    'event_data.c': true,
    count: 10,
  };

  await comp.fetchNewestEvent(item);

  expect(item.newest.soc_id).toBe('100');
  
  expect(eventSearch).toHaveBeenCalledTimes(1);
  expect(eventSearch).toHaveBeenCalledWith('events/', {
    params: {
      query: 'tags:alert AND a:"1" AND b:"2" AND c:"true" AND NOT event.acknowledged:true AND NOT event.escalated:true | sortby @timestamp',
      range: 'x - y',
      format: comp.i18n.timePickerSample,
      zone: 'zone',
      eventLimit: 1,
      metricLimit: 0,
    }
  });

  comp.filterToggles[0].enabled = true;
  comp.filterToggles[1].enabled = true;
  comp.queryBaseFilter = '';
  comp.query = '* AND source.ip:10.67.100.14 | groupby rule.name';
  delete item.newest;
  resetPapi();
  const eventSearch2 = mockPapi('get', { data: { events: [{ id: '100', payload: { a: 1, b: "2", c: true } }] } });

  await comp.fetchNewestEvent(item);

  expect(item.newest.soc_id).toBe('100');
  
  expect(eventSearch2).toHaveBeenCalledTimes(1);
  expect(eventSearch2).toHaveBeenCalledWith('events/', {
    params: {
      query: '(* AND source.ip:10.67.100.14) AND a:"1" AND b:"2" AND c:"true" AND event.acknowledged:true AND event.escalated:true | sortby @timestamp',
      range: 'x - y',
      format: comp.i18n.timePickerSample,
      zone: 'zone',
      eventLimit: 1,
      metricLimit: 0,
    }
  });

  resetPapi();
});

test('fetchNewestEvent searches the missing bucket by its marker, not its label', async () => {
  const eventSearch = mockPapi('get', { data: { events: [{ id: '100', payload: {} }] } });
  comp.filterToggles = [];
  comp.queryBaseFilter = 'tags:alert';

  await comp.fetchNewestEvent({ 'event.so_alerttriage.assessment': comp.i18n.__missing__, 'rule.name': 'A', count: 3 });

  expect(eventSearch.mock.calls[0][1].params.query).toContain('event.so_alerttriage.assessment:"__missing__" AND rule.name:"A"');
});

test('fetchNewestEvent filters on a zero group value', async () => {
  const eventSearch = mockPapi('get', { data: { events: [{ id: '100', payload: {} }] } });
  comp.filterToggles = [];
  comp.queryBaseFilter = 'tags:alert';

  await comp.fetchNewestEvent({ 'source.port': 0, 'rule.name': 'A', count: 3 });

  expect(eventSearch.mock.calls[0][1].params.query).toContain('source.port:"0" AND rule.name:"A"');
});

test('isComplexQuery', () => {
  expect(comp.isComplexQuery('')).toBe(false);
  expect(comp.isComplexQuery('*')).toBe(false);
  expect(comp.isComplexQuery('foo:bar')).toBe(false);
  expect(comp.isComplexQuery('foo:"bar"')).toBe(false);
  expect(comp.isComplexQuery('foo:"bar \"car\""')).toBe(false);
  expect(comp.isComplexQuery('foo:bar AND cat:dog')).toBe(false);
  expect(comp.isComplexQuery('foo:bar AND qry:"(cat:dog OR fish:bowl)"')).toBe(false);
  expect(comp.isComplexQuery('foo:bar AND qry:"this is a \"test\" (cat:dog OR fish:bowl)"')).toBe(false);
  expect(comp.isComplexQuery('foo:bar AND (cat:dog OR fish:bowl)')).toBe(true);
  expect(comp.isComplexQuery('foo:bar AND cat:(dog OR fish)')).toBe(true);
  expect(comp.isComplexQuery('foo:bar AND ((cat:(dog OR fish) OR some:thing))')).toBe(true);
});

test('toggleAllQuestions', () => {
  let event = {
    questions: [{}, {}, {}]
  };
  let index = 0;
  let expand = true;
  comp.expandedPlaybookQuestions = {};

  // expand
  comp.toggleAllQuestions(event, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [0, 1, 2] });

  // expand a different index
  index = 1;
  comp.toggleAllQuestions(event, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [0, 1, 2], 1: [0, 1, 2] });

  // collapse non-existing index
  index = 2;
  expand = false;
  comp.toggleAllQuestions(event, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [0, 1, 2], 1: [0, 1, 2], 2: [] });

  // collapse existing, expanded index
  index = 0;
  comp.toggleAllQuestions(event, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [], 1: [0, 1, 2], 2: [] });

  // expand existing, partially expanded
  comp.expandedPlaybookQuestions[0] = [1];
  expand = true;
  comp.toggleAllQuestions(event, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [1, 0, 2], 1: [0, 1, 2], 2: [] });

  // no changes when expanding an already expanded group, even if out of order
  comp.toggleAllQuestions(event, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [1, 0, 2], 1: [0, 1, 2], 2: [] });

  // no change when collapsing an already collapsed group
  index = 2;
  expand = false;
  comp.toggleAllQuestions(event, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [1, 0, 2], 1: [0, 1, 2], 2: [] });

  // handle aggregate event
  let aggEvent = {
    newest: event,
  };

  expand = true;
  comp.toggleAllQuestions(aggEvent, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [1, 0, 2], 1: [0, 1, 2], 2: [0, 1, 2] });

  // handle event that doesn't have playbooks yet
  const _setTimeout = global.setTimeout;
  const setTimeoutMock = jest.fn();
  global.setTimeout = setTimeoutMock;

  let emptyEvent = {};
  index = 0;
  expand = true;

  comp.toggleAllQuestions(emptyEvent, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [1, 0, 2], 1: [0, 1, 2], 2: [0, 1, 2] });
  expect(setTimeoutMock).toHaveBeenCalledTimes(1);

  // handle agg event that doesn't have playbooks yet
  aggEvent.newest = emptyEvent;
  setTimeoutMock.mockClear();
  
  comp.toggleAllQuestions(aggEvent, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [1, 0, 2], 1: [0, 1, 2], 2: [0, 1, 2] });
  expect(setTimeoutMock).toHaveBeenCalledTimes(1);
  
  // handle event that's loading playbooks
  emptyEvent.playbookLoading = true;
  emptyEvent.playbooks = null;
  setTimeoutMock.mockClear();
  
  comp.toggleAllQuestions(emptyEvent, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [1, 0, 2], 1: [0, 1, 2], 2: [0, 1, 2] });
  expect(setTimeoutMock).toHaveBeenCalledTimes(1);

  // handle agg event that's loading playbooks
  aggEvent.newest = emptyEvent;
  setTimeoutMock.mockClear();
  
  comp.toggleAllQuestions(aggEvent, index, expand);
  expect(comp.expandedPlaybookQuestions).toStrictEqual({ 0: [1, 0, 2], 1: [0, 1, 2], 2: [0, 1, 2] });
  expect(setTimeoutMock).toHaveBeenCalledTimes(1);

  global.setTimeout = _setTimeout;
});

test('loadPlaybook', async () => {
  let event = {
    'soc_id': '123',
  };

  const playbooks = [{ id: '1', questions: [] }, { id: '2', questions: [] }];

  let papiMock = mockPapi('get', Promise.resolve({ data: playbooks })); // convert stage (fired first)
  mockPapi('get', { data: playbooks }); // skeleton
  comp.expandedPlaybookQuestions = {};

  await comp.loadPlaybook(event, 0);

  expect(papiMock).toHaveBeenCalledWith('playbook/event/123?stage=skeleton&ts=');
  expect(papiMock).toHaveBeenCalledWith('playbook/event/123?stage=convert&ts=', expect.anything());
  expect(event.playbooks).toStrictEqual(playbooks);
  expect(event.playbookLoading).toBe(undefined);
  expect(event.playbookErr).toBe(false);
  expect(event.playbookNone).toBe(false);
  expect(event.questions).toHaveLength(0);
  expect(comp.expandedPlaybookQuestions[0]).toEqual([]);

  resetPapi();
  papiMock = mockPapi('get', null, 'error');

  event = {
    'soc_id': '456',
  };

  comp.loadPlaybook(event, 0);

  expect(papiMock).toHaveBeenCalledWith('playbook/event/456?stage=convert&ts=', expect.anything());
  expect(papiMock).toHaveBeenCalledTimes(1);
  expect(event.playbookErr).toBe(true);
  expect(event.playbooks).toBe(null);

  event = {};

  comp.loadPlaybook(event, 0);

  expect(event.playbookErr).toBe(true);

  papiMock.mockClear();

  event = { playbooks: '' };

  comp.loadPlaybook(event, 0);
  expect(event.playbookErr).toBe(undefined);
  expect(event.playbookLoading).toBe(undefined);
  expect(papiMock).toHaveBeenCalledTimes(0);

  event = { playbookLoading: '' };

  comp.loadPlaybook(event, 0);
  expect(event.playbooks).toBe(undefined);
  expect(event.playbookErr).toBe(undefined);
  expect(papiMock).toHaveBeenCalledTimes(0);

  event = { playbookErr: true };

  comp.loadPlaybook(event, 0);
  expect(event.playbooks).toBe(undefined);
  expect(event.playbookLoading).toBe(undefined);
  expect(papiMock).toHaveBeenCalledTimes(0);

  resetPapi();
});

test('loadPlaybook fetches the skeleton by detection when rule.uuid is present', async () => {
  const event = {
    'soc_id': '123',
    'rule.uuid': 'abc-123',
    'soc_timestamp': '2023-10-01T12:00:00Z',
  };

  const playbooks = [{ id: '1', questions: [] }];

  const papiMock = mockPapi('get', Promise.resolve({ data: playbooks })); // convert stage (fired first)
  mockPapi('get', { data: playbooks }); // skeleton via detection route
  comp.expandedPlaybookQuestions = {};

  await comp.loadPlaybook(event, 0);

  expect(papiMock).toHaveBeenCalledWith('playbook/event/123?stage=convert&ts=2023-10-01T12%3A00%3A00Z', expect.anything());
  expect(papiMock).toHaveBeenCalledWith('playbook/detection/abc-123');
  expect(event.playbooks).toStrictEqual(playbooks);
  expect(event.playbookErr).toBe(false);
  expect(event.playbookNone).toBe(false);

  resetPapi();
});

test('loadPlaybook reports an empty playbook list as a distinct no-playbooks state', async () => {
  const event = {
    'soc_id': '123',
    'rule.uuid': 'abc-123',
  };

  const papiMock = mockPapi('get', Promise.resolve({ data: [] })); // convert stage (fired first)
  mockPapi('get', { data: [] }); // skeleton via detection route
  comp.expandedPlaybookQuestions = {};

  await comp.loadPlaybook(event, 0);

  expect(event.playbooks).toBe(null);
  expect(event.playbookErr).toBe(false);
  expect(event.playbookNone).toBe(true);

  // the convert request is aborted when there are no playbooks
  const convertConfig = papiMock.mock.calls[0][1];
  expect(convertConfig.signal.aborted).toBe(true);

  resetPapi();
});

test('loadPlaybook answers questions progressively', async () => {
  const event = {
    'soc_id': '789',
    'soc_timestamp': '2023-10-01T12:00:00Z',
  };

  const skeleton = [
    {
      id: '1',
      questions: [
        { id: 'q1', question: 'Agg?', query: 'aggregation: true\nquery: test', range: '-1h' },
        { id: 'q2', question: 'NonAgg?', query: 'aggregation: false\nquery: test', range: '-1h' },
        { id: 'q3', question: 'Self?', query: 'aggregation: false\nquery: test', range: null },
        { id: 'q4', question: 'Summary?', query: 'aggregation: false\nquery: test', range: null },
      ],
    },
  ];

  const converted = [
    {
      id: '1',
      questions: [
        { id: 'q1', oqlQuery: 'agg-oql', fields: ['source.ip'], isAggregate: true },
        { id: 'q2', oqlQuery: 'nonagg-oql', fields: ['field2'], isAggregate: false },
        { id: 'q3', oqlQuery: 'self-oql', fields: [], isAggregate: false },
        { id: 'q4', oqlQuery: 'summary-oql', fields: ['rule.summary'], isAggregate: false },
      ],
    },
  ];

  const papiMock = mockPapi('get', Promise.resolve({ data: converted })); // convert stage (fired first)
  mockPapi('get', { data: skeleton });
  const papiPostMock = mockPapi('post', { data: { queryResults: [{ payload: { 'Count': 3, 'source.ip': '1.2.3.4' } }] } }); // q1
  mockPapi('post', { data: { queryResults: [] } }); // q2

  comp.$root.batchLookup = jest.fn();
  comp.expandedPlaybookQuestions = {};

  await comp.loadPlaybook(event, 0);

  expect(papiMock).toHaveBeenCalledWith('playbook/event/789?stage=skeleton&ts=2023-10-01T12%3A00%3A00Z');
  expect(papiMock).toHaveBeenCalledWith('playbook/event/789?stage=convert&ts=2023-10-01T12%3A00%3A00Z', expect.anything());

  // questions remain in playbook order
  expect(event.questions).toHaveLength(4);
  expect(event.questions[0].id).toBe('q1');
  expect(event.questions[1].id).toBe('q2');
  expect(event.questions[2].id).toBe('q3');
  expect(event.questions[3].id).toBe('q4');

  // aggregate question: Count column prepended, server-executed results attached
  expect(event.questions[0].isAggregate).toBe(true);
  expect(event.questions[0].oqlQuery).toBe('agg-oql');
  expect(event.questions[0].fields).toStrictEqual(['Count', 'source.ip']);
  expect(event.questions[0].queryResults).toStrictEqual([{ payload: { 'Count': 3, 'source.ip': '1.2.3.4' } }]);
  expect(event.questions[0].status).toBe('done');

  // non-aggregate question: @timestamp prepended, no results
  expect(event.questions[1].isAggregate).toBe(false);
  expect(event.questions[1].fields).toStrictEqual(['@timestamp', 'field2']);
  expect(event.questions[1].queryResults).toStrictEqual([]);
  expect(event.questions[1].status).toBe('done');

  // rangeless question: answered by the alert itself, no @timestamp prepended
  expect(event.questions[2].fields).toStrictEqual(['soc_timestamp']);
  expect(event.questions[2].queryResults).toHaveLength(1);
  expect(event.questions[2].queryResults[0].payload).toMatchObject({ 'soc_id': '789' });
  expect(event.questions[2].queryResults[0].payload.questions).toBe(undefined); // no self-reference
  expect(event.questions[2].status).toBe('done');
  expect(event.questions[3].fields).toStrictEqual(['rule.summary']);

  // ranged questions are executed server-side, anchored to the alert timestamp
  expect(papiPostMock).toHaveBeenCalledTimes(2);
  expect(papiPostMock).toHaveBeenCalledWith('playbook/question?ts=2023-10-01T12%3A00%3A00Z', {
    range: '-1h',
    oqlQuery: 'agg-oql',
    fields: ['source.ip'],
    isAggregate: true,
  });
  expect(papiPostMock).toHaveBeenCalledWith('playbook/question?ts=2023-10-01T12%3A00%3A00Z', {
    range: '-1h',
    oqlQuery: 'nonagg-oql',
    fields: ['field2'],
    isAggregate: false,
  });

  // question 1 always expanded; questions with data expand as results arrive
  expect(comp.expandedPlaybookQuestions[0]).toEqual([0, 2, 3]);

  expect(comp.$root.batchLookup).toHaveBeenCalledWith(['1.2.3.4'], comp);

  resetPapi();
});

test('loadPlaybook expands first question before answers arrive', async () => {
  const event = {
    'soc_id': '789',
  };

  const skeleton = [
    {
      id: '1',
      questions: [
        { id: 'q1', question: 'One?', query: 'aggregation: false\nquery: test', range: '-1h' },
        { id: 'q2', question: 'Two?', query: 'aggregation: false\nquery: test', range: '-1h' },
      ],
    },
  ];

  mockPapi('get', Promise.resolve({ data: skeleton })); // convert stage (fired first, ignored here)
  mockPapi('get', { data: skeleton });
  comp.expandedPlaybookQuestions = {};
  comp.answerPlaybookQuestions = jest.fn(); // halt before conversion

  await comp.loadPlaybook(event, 0);

  expect(event.questions).toHaveLength(2);
  expect(event.questions[0].status).toBe('running');
  expect(event.questions[1].status).toBe('running');
  expect(comp.expandedPlaybookQuestions[0]).toEqual([0]);
  expect(comp.answerPlaybookQuestions).toHaveBeenCalledWith(event, 0, expect.anything());

  resetPapi();
});

test('answerPlaybookQuestions fails ranged questions but self-answers rangeless ones when conversion fails', async () => {
  const q1 = { status: 'running', range: '-1h' };
  const q2 = { status: 'running', range: null };
  const event = {
    'soc_id': '789',
    playbooks: [{ id: '1', questions: [q1, q2] }],
    questions: [q1, q2],
  };

  comp.expandedPlaybookQuestions = { 0: [] };
  comp.$root.batchLookup = jest.fn();

  await comp.answerPlaybookQuestions(event, 0, Promise.reject(new Error('convert failed')));

  expect(q1.status).toBe('error');
  expect(q1.queryResults).toStrictEqual([]);

  // the rangeless question is still answered by the alert, with a fallback column
  expect(q2.status).toBe('done');
  expect(q2.queryResults).toHaveLength(1);
  expect(q2.queryResults[0].payload).toMatchObject({ 'soc_id': '789' });
  expect(q2.queryResults[0].payload.questions).toBe(undefined); // no self-reference
  expect(q2.fields).toStrictEqual(['soc_timestamp']);

  resetPapi();
});

test('answerPlaybookQuestions marks ranged questions without a converted query failed', async () => {
  const q1 = { status: 'running', range: '-1h' };
  const q2 = { status: 'running', range: '-1h' };
  const q3 = { status: 'running', range: null };
  const event = {
    playbooks: [{ id: '1', questions: [q1, q2, q3] }],
    questions: [q1, q2, q3],
  };

  const converted = [
    {
      id: '1',
      questions: [{ oqlQuery: 'oql-1', fields: ['f1'], isAggregate: false }, { oqlQuery: '' }, { oqlQuery: '' }],
    },
  ];

  comp.runPlaybookQuery = jest.fn();

  await comp.answerPlaybookQuestions(event, 0, Promise.resolve({ data: converted }));

  expect(q1.oqlQuery).toBe('oql-1');
  expect(q1.queryFields).toStrictEqual(['f1']);
  expect(q1.isAggregate).toBe(false);
  expect(q1.fields).toStrictEqual(['@timestamp', 'f1']);
  expect(q1.status).toBe('running');

  // a ranged question with no converted query cannot run
  expect(q2.status).toBe('error');
  expect(q2.queryResults).toStrictEqual([]);

  // a rangeless question is unaffected by its missing conversion
  expect(q3.status).toBe('running');

  expect(comp.runPlaybookQuery).toHaveBeenCalledTimes(3);
});

test('answerPlaybookQuestions matches converted playbooks strictly by id', async () => {
  const q1 = { status: 'running', range: '-1h' };
  const event = {
    playbooks: [{ id: '1', questions: [q1] }],
    questions: [q1],
  };

  // a converted playbook with a different id must not be matched by position
  const converted = [{ id: 'other', questions: [{ oqlQuery: 'wrong-oql' }] }];

  comp.runPlaybookQuery = jest.fn();

  await comp.answerPlaybookQuestions(event, 0, Promise.resolve({ data: converted }));

  expect(q1.oqlQuery).toBe(undefined);
  expect(q1.status).toBe('error');
  expect(q1.queryResults).toStrictEqual([]);
});

test('runPlaybookQuery marks question failed when search fails', async () => {
  const question = { status: 'running', range: '-1h', oqlQuery: 'oql', isAggregate: false };
  const event = { 'soc_id': '789' };

  mockPapi('post', null, 'error');
  comp.expandedPlaybookQuestions = { 0: [0] };
  comp.$root.batchLookup = jest.fn();

  await comp.runPlaybookQuery(event, 0, question, 1);

  expect(question.status).toBe('error');
  expect(question.queryResults).toStrictEqual([]);
  expect(comp.expandedPlaybookQuestions[0]).toEqual([0]);

  resetPapi();
});

test('runPlaybookQuery tolerates a response without queryResults', async () => {
  const question = { status: 'running', range: '-1h', oqlQuery: 'oql', isAggregate: false };
  const event = { 'soc_id': '789' };

  mockPapi('post', { data: {} });
  comp.expandedPlaybookQuestions = { 0: [] };
  comp.$root.batchLookup = jest.fn();

  await comp.runPlaybookQuery(event, 0, question, 0);

  expect(question.status).toBe('done');
  expect(question.queryResults).toStrictEqual([]);

  resetPapi();
});

test('pickQuestionColor', () => {
  question = {}

  c = comp.pickQuestionColor(question);
  expect(c).toBe('no-data');

  question = {
    queryResults: [],
  };

  c = comp.pickQuestionColor(question);
  expect(c).toBe('no-data');

  question = {
    status: 'done',
    queryResults: [],
  };

  c = comp.pickQuestionColor(question);
  expect(c).toBe('no-data');

  question = {
    queryResults: [{}],
  };

  c = comp.pickQuestionColor(question);
  expect(c).toBe('has-answers');

  question = {
    status: 'done',
    queryResults: [{}],
  };

  c = comp.pickQuestionColor(question);
  expect(c).toBe('has-answers');

  // in-flight questions are neutral until their query completes
  question = {
    status: 'running',
  };

  c = comp.pickQuestionColor(question);
  expect(c).toBe('query-running');

  question = {
    status: 'running',
    queryResults: [{}],
  };

  c = comp.pickQuestionColor(question);
  expect(c).toBe('query-running');

  question = {
    status: 'error',
    queryResults: [],
  };

  c = comp.pickQuestionColor(question);
  expect(c).toBe('has-error');
});

test('isQuestionRunning', () => {
  expect(comp.isQuestionRunning({ status: 'running' })).toBe(true);
  expect(comp.isQuestionRunning({ status: 'done' })).toBe(false);
  expect(comp.isQuestionRunning({ status: 'error' })).toBe(false);
  expect(comp.isQuestionRunning({})).toBe(false);
});

test('isQuestionError', () => {
  expect(comp.isQuestionError({ status: 'error' })).toBe(true);
  expect(comp.isQuestionError({ status: 'done' })).toBe(false);
  expect(comp.isQuestionError({ status: 'running' })).toBe(false);
  expect(comp.isQuestionError({})).toBe(false);
});

test('getExpandedData', () => {
  let obj = {};

  let data = comp.getExpandedData(obj);
  expect(data).toStrictEqual([]);

  obj = {
    A: 1,
    B: 2,
    C: 3,
  };

  data = comp.getExpandedData(obj);

  // sort data by key for deterministic check
  data.sort((a, b) => a.key.localeCompare(b.key));

  expect(data).toStrictEqual([
    { key: 'A', value: 1 },
    { key: 'B', value: 2 },
    { key: 'C', value: 3 },
  ]);

  obj = {
    C: 'six',
    _row_idx_: -1,
    B: 'five',
    _isSelected: false,
    playbooks: null,
    A: 'four',
  };

  data = comp.getExpandedData(obj);
  data.sort((a, b) => a.key.localeCompare(b.key));

  expect(data).toStrictEqual([
    { key: 'A', value: 'four' },
    { key: 'B', value: 'five' },
    { key: 'C', value: 'six' },
  ]);

  obj = {
    _row_idx_: 10,
    _isSelected: true,
    playbooks: [{}],
  };

  data = comp.getExpandedData(obj);
  expect(data).toStrictEqual([]);
});

// AI Investigation Tests
test('generateQueryList', () => {
  comp.investigationMsg = 'Investigate alert {socId} with rule {ruleUuid} for potential threats';

  const item = {
    soc_id: 'alert123',
    'rule.uuid': 'rule-uuid-123',
    'rule.name': 'Suspicious Activity',
    'event.severity_label': 'high',
    'soc_timestamp': '2023-10-01T12:00:00Z',
    'source.ip': '192.168.1.100',
    'destination.ip': '10.0.0.1',
    'event.module': 'suricata',
    'event.dataset': 'suricata.eve',
    'message': 'Suspicious network activity detected',
    'rule.rule': 'alert tcp any any -> any any (msg:"Test"; sid:1;)'
  };

  const queryList = comp.generateQueryList(item);

  expect(queryList.investigation).toBe(true);
  expect(queryList.socId).toBe('alert123');
  expect(queryList.ruleUuid).toBe('rule-uuid-123');
});

test('startAIInvestigation - individual alert', async () => {
  const item = {
    soc_id: 'alert123',
    'rule.uuid': 'rule-uuid-123',
    'rule.name': 'Test Rule'
  };

  comp.generateQueryList = jest.fn().mockReturnValue({ investigation: true, socId: 'alert123' });
  comp.$router = { push: jest.fn() };

  await comp.startAIInvestigation(item);

  expect(comp.$router.push).not.toHaveBeenCalled();
  expect(comp.investigationMenu.visible).toBe(true);
  expect(comp.investigationMenu.items).toEqual([]);
  expect(comp.investigationMenu.newLink).toEqual({
    name: 'assistant',
    params: { sessionId: expect.any(String) },
    query: { investigation: true, socId: 'alert123' }
  });
});

test('startAIInvestigation - grouped alert', async () => {
  const item = {
    count: 5,
    'rule.uuid': 'rule-uuid-123',
    'rule.name': 'Test Rule'
  };

  comp.fetchNewestEvent = jest.fn().mockResolvedValue();
  item.newest = {
    soc_id: 'alert456',
    'rule.uuid': 'rule-uuid-123',
    'rule.name': 'Test Rule'
  };

  comp.generateQueryList = jest.fn().mockReturnValue({ investigation: true, socId: 'alert456' });

  await comp.startAIInvestigation(item);

  expect(comp.fetchNewestEvent).toHaveBeenCalledWith(item);
  expect(comp.investigationMenu.newLink.query).toEqual({ investigation: true, socId: 'alert456' });
});

test('openAssessment expands the row onto its AI Investigation tab', () => {
  const item = { _row_idx_: 3, count: 5 };
  const domEvent = { stopPropagation: jest.fn() };
  comp.investigateEnabled = true;
  comp.expandedEvents = [];
  comp.activeTabs = { 3: 'alert' };
  comp.fetchNewestEvent = jest.fn();

  comp.openAssessment(domEvent, item);
  expect(domEvent.stopPropagation).toHaveBeenCalled();
  expect(comp.expandedEvents).toEqual([3]);
  expect(comp.activeTabs[3]).toBe('investigation');
  expect(comp.fetchNewestEvent).toHaveBeenCalledWith(item);

  comp.activeTabs[3] = 'alert';
  comp.openAssessment(domEvent, item);
  expect(comp.expandedEvents).toEqual([3]);
  expect(comp.activeTabs[3]).toBe('investigation');
  expect(comp.fetchNewestEvent).toHaveBeenCalledTimes(1);
});

test('openAssessment leaves the click to quick actions without the AI Investigation tab', () => {
  const domEvent = { stopPropagation: jest.fn() };
  comp.investigateEnabled = false;
  comp.expandedEvents = [];
  comp.activeTabs = {};

  comp.openAssessment(domEvent, { _row_idx_: 3, count: 5 });
  expect(domEvent.stopPropagation).not.toHaveBeenCalled();
  expect(comp.expandedEvents).toEqual([]);
  expect(comp.activeTabs).toEqual({});

  comp.investigateEnabled = true;
  comp.$root.user = { id: 'limited-1', roles: ['limited-analyst'] };
  comp.openAssessment(domEvent, { _row_idx_: 3, count: 5 });
  expect(domEvent.stopPropagation).not.toHaveBeenCalled();
  expect(comp.expandedEvents).toEqual([]);
});

test('startAIInvestigation - an existing investigation is offered, not opened', async () => {
  const item = {
    soc_id: 'alert123',
    'rule.uuid': 'rule-uuid-123',
    'event.investigated': true,
    'event.so_investigations': [{ session_id: 'existing_session_123' }],
  };
  comp.$router = { push: jest.fn() };

  await comp.startAIInvestigation(item, { button: 0, currentTarget: {} });

  expect(comp.$router.push).not.toHaveBeenCalled();
  expect(comp.investigationMenu.items.map(i => i.to)).toEqual([{ name: 'assistant', params: { sessionId: 'existing_session_123' } }]);
});

test('startAIInvestigation - middle click opens the menu too', async () => {
  const item = { soc_id: 'alert123', 'rule.uuid': 'rule-uuid-123' };
  const button = {};

  await comp.startAIInvestigation(item, { button: 1, currentTarget: button });

  expect(comp.investigationMenu.visible).toBe(true);
  expect(comp.investigationMenu.target).toBe(button);
});

test('startAIInvestigation - right click ignored', async () => {
  const item = {
    soc_id: 'alert123',
    'rule.uuid': 'rule-uuid-123'
  };

  comp.$router = { push: jest.fn() };
  const event = { button: 2 }; // Right click

  await comp.startAIInvestigation(item, event);

  expect(comp.$router.push).not.toHaveBeenCalled();
});

test('startAIInvestigation - no soc_id error', async () => {
  const item = {
    'rule.uuid': 'rule-uuid-123'
    // Missing soc_id
  };

  comp.$root.showError = jest.fn();

  await comp.startAIInvestigation(item);

  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.aiInvestigationUnableToIdentify);
});

test('startAIInvestigation - fetch newest event error', async () => {
  const item = {
    count: 5,
    'rule.uuid': 'rule-uuid-123'
  };

  comp.fetchNewestEvent = jest.fn().mockRejectedValue(new Error('Fetch error'));
  comp.$root.showError = jest.fn();

  await comp.startAIInvestigation(item);

  expect(comp.$root.showError).toHaveBeenCalledWith(comp.i18n.aiInvestigationUnableToFetchNewest + ': Fetch error');
});

test('getAIInvestigationButtonColor - individual alert not investigated', () => {
  const item = { soc_id: 'alert123' };
  comp.aiInvestigations = {};

  const color = comp.getAIInvestigationButtonColor(item);
  expect(color).toBe('');
});

test('getAIInvestigationButtonColor - individual alert investigated', () => {
  const item = {
    soc_id: 'alert123',
    'event.investigated': true
  };

  const color = comp.getAIInvestigationButtonColor(item);
  expect(color).toBe('icon');
});

test('getAIInvestigationButtonColor - grouped alert', () => {
  const item = { count: 5 };

  const color = comp.getAIInvestigationButtonColor(item);
  expect(color).toBe('');
});

test('getAIInvestigationTooltip - individual alert not investigated', () => {
  const item = { soc_id: 'alert123' };
  comp.aiInvestigations = {};

  const tooltip = comp.getAIInvestigationTooltip(item);
  expect(tooltip).toBe(comp.i18n.aiInvestigate);
});

test('getAIInvestigationTooltip - individual alert investigated', () => {
  const item = {
    soc_id: 'alert123',
    'event.so_investigations': [{ session_id: 'session_123456' }],
  };

  const tooltip = comp.getAIInvestigationTooltip(item);
  expect(tooltip).toBe(comp.i18n.aiInvestigateView);
});

test('getAIInvestigationTooltip - grouped alert', () => {
  const item = { count: 5 };

  const tooltip = comp.getAIInvestigationTooltip(item);
  expect(tooltip).toBe(comp.i18n.aiInvestigateMostRecent);
});

test('startAIInvestigation - an automated investigation carries its alert', async () => {
  const item = { soc_id: 'alert123', 'rule.uuid': 'r', 'event.so_alerttriage.session_id': 'triage_1' };

  await comp.startAIInvestigation(item);

  expect(comp.investigationMenu.items.map(i => i.to)).toEqual([{ name: 'assistant', params: { sessionId: 'triage_1' }, query: { alert: 'alert123' } }]);
});

test('the menu leaves out other users\' private sessions, and never your own', async () => {
  const item = {
    soc_id: 'alert123', 'rule.uuid': 'r',
    'event.so_investigations': [
      { session_id: 'mine_1', user_id: 'analyst-1' },
      { session_id: 'shared_1', user_id: 'u2' },
      { session_id: 'private_1', user_id: 'u3' },
      { session_id: 'unknown_1', user_id: 'u4' },
    ],
  };
  comp.$root.formatDateTime = t => t;
  const post = mockPapi('post', { data: { shared_1: true, private_1: false } });

  await comp.startAIInvestigation(item);

  expect(post).toHaveBeenCalledWith('/assistant/sessions/access', { sessionIds: ['unknown_1', 'private_1', 'shared_1'] });
  expect(comp.investigationMenu.items.map(i => i.sessionId)).toEqual(['unknown_1', 'shared_1', 'mine_1']);
  expect(comp.investigationMenu.items[2]).toMatchObject({ mine: true, subtitle: comp.i18n.aiInvestigationYou });
});

test('a failed access check lists every session', async () => {
  const item = { soc_id: 'alert123', 'rule.uuid': 'r', 'event.so_investigations': [{ session_id: 'private_1', user_id: 'u3' }] };
  mockPapi('post', null, new Error('down'));

  await comp.startAIInvestigation(item);

  expect(comp.investigationMenu.items.map(i => i.sessionId)).toEqual(['private_1']);
});

test('your own sessions open the menu without an access check', async () => {
  const item = { soc_id: 'alert123', 'rule.uuid': 'r', 'event.so_investigations': [{ session_id: 'mine_1', user_id: 'analyst-1' }] };
  const post = mockPapi('post', {});

  await comp.startAIInvestigation(item);

  expect(post).not.toHaveBeenCalled();
  expect(comp.investigationMenu.items).toHaveLength(1);
});

test('a role that cannot start investigations gets a menu without Start New Investigation', async () => {
  comp.$root.user = { id: 'auditor-1', roles: ['auditor'] };
  const item = { soc_id: 'alert123', 'rule.uuid': 'r' };

  await comp.startAIInvestigation(item);

  expect(comp.investigationMenu.visible).toBe(true);
  expect(comp.investigationMenu.newLink).toBeNull();
  expect(comp.$root.canReadInvestigations()).toBe(true);

  comp.$root.user = { id: 'limited-1', roles: ['limited-analyst'] };
  expect(comp.$root.canReadInvestigations()).toBe(false);
  expect(comp.$root.canStartInvestigations()).toBe(false);
});

test('startAIInvestigation - several investigations offer a choice, automated first', async () => {
  const item = {
    soc_id: 'alert123', 'rule.uuid': 'r',
    'event.investigated': true,
    'event.so_investigations': [
      { session_id: 'manual_1', user_id: 'u1', timestamp: 't1' },
      { session_id: 'manual_2', user_id: 'u2', timestamp: 't2' },
    ],
    'event.so_alerttriage.session_id': 'triage_1',
  };
  comp.$router = { push: jest.fn() };
  comp.$root.formatDateTime = t => t;
  comp.$root.getUserByIdViaCache = id => (id === 'u2' ? { email: 'two@example.com' } : null);
  const button = {};

  await comp.startAIInvestigation(item, { button: 0, currentTarget: button });

  expect(comp.$router.push).not.toHaveBeenCalled();
  expect(comp.investigationMenu.visible).toBe(true);
  expect(comp.investigationMenu.target).toBe(button);
  expect(comp.investigationMenu.items.map(i => [i.to, i.subtitle])).toEqual([
    [{ name: 'assistant', params: { sessionId: 'triage_1' }, query: { alert: 'alert123' } }, ''],
    [{ name: 'assistant', params: { sessionId: 'manual_2' } }, 'two@example.com · t2'],
    [{ name: 'assistant', params: { sessionId: 'manual_1' } }, 'u1 · t1'],
  ]);
});

test('a new investigation always gets a fresh session, even beside existing ones', () => {
  const item = { soc_id: 'alert123', 'event.so_investigations': [{ session_id: 'manual_1' }] };
  comp.generateQueryList = jest.fn().mockReturnValue({ investigation: true, socId: 'alert123' });

  const first = comp.newInvestigationLink(item);
  const second = comp.newInvestigationLink(item);

  expect(first.query).toEqual({ investigation: true, socId: 'alert123' });
  expect(first.params.sessionId).not.toBe('manual_1');
  expect(first.params.sessionId).not.toBe(second.params.sessionId);
});

test('startAIInvestigation - a group reads its investigations from its newest triaged alert', async () => {
  const item = { count: 5, 'rule.uuid': 'r' };
  comp.fetchNewestEvent = jest.fn(async () => {
    item.newest = { soc_id: 'newest', 'event.investigated': true, 'event.so_investigations': [{ session_id: 'manual_1' }] };
    item.newestTriaged = { soc_id: 'older', 'event.so_alerttriage.session_id': 'triage_1' };
  });
  comp.generateQueryList = jest.fn(alert => ({ investigation: true, socId: alert.soc_id }));

  await comp.startAIInvestigation(item, { button: 0, currentTarget: {} });

  expect(comp.investigationMenu.items.map(i => i.to)).toEqual([{ name: 'assistant', params: { sessionId: 'triage_1' }, query: { alert: 'older' } }]);
  expect(comp.investigationMenu.newLink.query.socId).toBe('older');
});

test('fetchNewestTriagedEvent looks past an untriaged newest alert', async () => {
  const item = { count: 5, newest: { soc_id: 'newest' } };
  const get = mockPapi('get', { data: { events: [{ id: 'older', payload: { 'event.so_alerttriage.session_id': 'triage_1' } }] } });

  await comp.fetchNewestTriagedEvent(item, ['rule.name:"X"']);

  expect(get.mock.calls[0][1].params.query).toBe('rule.name:"X" AND _exists_:event.so_alerttriage.session_id | sortby @timestamp');
  expect(item.newestTriaged.soc_id).toBe('older');

  const triaged = { count: 5, newest: { 'event.so_alerttriage.session_id': 'triage_2' } };
  await comp.fetchNewestTriagedEvent(triaged, []);
  expect(get).toHaveBeenCalledTimes(1);
  expect(triaged.newestTriaged).toBeUndefined();
});

test('fetchNewestEvent only looks up the newest triaged alert for users who can read investigations', async () => {
  mockPapi('get', { data: { events: [{ id: '100', payload: {} }] } });
  comp.investigateEnabled = true;
  comp.fetchNewestTriagedEvent = jest.fn();

  await comp.fetchNewestEvent({ 'rule.name': 'A', count: 3 });
  expect(comp.fetchNewestTriagedEvent).toHaveBeenCalledTimes(1);

  comp.$root.user = { id: 'limited-1', roles: ['limited-analyst'] };
  mockPapi('get', { data: { events: [{ id: '100', payload: {} }] } });
  await comp.fetchNewestEvent({ 'rule.name': 'A', count: 3 });
  expect(comp.fetchNewestTriagedEvent).toHaveBeenCalledTimes(1);
});

test('the microchip reflects automated investigations', () => {
  const automated = { soc_id: 'a', 'event.so_alerttriage.session_id': 'triage_1', 'event.so_alerttriage.timestamp': new Date().toISOString() };
  expect(comp.getAIInvestigationButtonColor(automated)).toBe('icon');
  expect(comp.getAIInvestigationTooltip(automated)).toContain(comp.i18n.aiInvestigateViewAutomated);

  const both = Object.assign({ 'event.investigated': true, 'event.so_investigations': [{ session_id: 'manual_1' }] }, automated);
  expect(comp.getAIInvestigationTooltip(both)).toBe(comp.i18n.aiInvestigateViewBoth);

  const failed = { soc_id: 'a', 'event.so_alerttriage.failed_count': 2 };
  expect(comp.getAIInvestigationButtonColor(failed)).toBe('warning');
  expect(comp.getAIInvestigationTooltip(failed)).toBe('Automated investigation failed after 2 attempts');

  expect(comp.getAIInvestigationButtonColor({ count: 5, newest: automated })).toBe('icon');
  expect(comp.getAIInvestigationTooltip({ count: 5, newest: { soc_id: 'n' }, newestTriaged: automated })).toContain(comp.i18n.aiInvestigateViewAutomated);
});

test('the microchip tooltip and menu name the automated assessment', async () => {
  const automated = { soc_id: 'a', 'event.so_alerttriage.session_id': 'triage_1', 'event.so_alerttriage.timestamp': '2026-10-01T12:00:00Z', 'event.so_alerttriage.assessment': 90 };
  expect(comp.getAIInvestigationTooltip(automated)).toMatch(/^View Automated Investigation · Likely Malicious · /);

  comp.$root.formatDateTime = t => t;
  await comp.startAIInvestigation(automated, { button: 0, currentTarget: {} });
  expect(comp.investigationMenu.items[0].subtitle).toBe('Likely Malicious · 2026-10-01T12:00:00Z');
});

test('routeForQuery swaps only the query', () => {
  comp.query = '* | groupby rule.name';
  const route = comp.routeForQuery('rule.name:"X"');
  expect(route.query.q).toBe('rule.name:"X"');
  expect(route.path).toBe(comp.category);
});

test('generateChatId creates unique ID', () => {
  const id1 = comp.generateChatId();
  const id2 = comp.generateChatId();
  
  expect(id1).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  expect(id2).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  expect(id1).not.toBe(id2);
});

test('populateEventTable - applies AI investigated filter', () => {
  const events = [
    { id: 'alert123', payload: { 'rule.name': 'Rule 1', 'event.investigated': true } },
    { id: 'alert456', payload: { 'rule.name': 'Rule 2' } }
  ];

  comp.extractSocValues = jest.fn()
    .mockReturnValueOnce({ soc_id: 'alert123', 'rule.name': 'Rule 1', 'event.investigated': true })
    .mockReturnValueOnce({ soc_id: 'alert456', 'rule.name': 'Rule 2' });
  comp.lookupSocIds = jest.fn();
  comp.lookupFieldValue = jest.fn().mockReturnValue('');
  comp.filterVisibleFields = jest.fn().mockReturnValue(['rule.name']);
  comp.populateEventHeaders = jest.fn();
  comp.isMultiSelect = jest.fn().mockReturnValue(false);
  comp.$root.batchLookup = jest.fn();

  comp.populateEventTable(events);

  // Both events should be in the table (no filtering based on investigation status)
  expect(comp.eventData).toHaveLength(2);
  expect(comp.eventData[0].soc_id).toBe('alert123');
  expect(comp.eventData[1].soc_id).toBe('alert456');
});

// checkAllFieldTruncation tests
test('checkAllFieldTruncation skips when gridLayoutExpansions is false', () => {
  comp.gridLayoutExpansions = false;
  const mockQuerySelectorAll = jest.fn();
  comp.$el = { querySelectorAll: mockQuerySelectorAll };

  comp.checkAllFieldTruncation();

  expect(mockQuerySelectorAll).not.toHaveBeenCalled();
});

test('checkAllFieldTruncation adds is-truncated class when value overflows', () => {
  comp.gridLayoutExpansions = true;
  const card = {
    querySelector: () => ({ scrollWidth: 200, clientWidth: 100 }),
    classList: { add: jest.fn(), remove: jest.fn() },
  };
  comp.$el = { querySelectorAll: () => [card] };

  comp.checkAllFieldTruncation();

  expect(card.classList.add).toHaveBeenCalledWith('is-truncated');
  expect(card.classList.remove).not.toHaveBeenCalled();
});

test('checkAllFieldTruncation removes is-truncated class when value fits', () => {
  comp.gridLayoutExpansions = true;
  const card = {
    querySelector: () => ({ scrollWidth: 100, clientWidth: 100 }),
    classList: { add: jest.fn(), remove: jest.fn() },
  };
  comp.$el = { querySelectorAll: () => [card] };

  comp.checkAllFieldTruncation();

  expect(card.classList.remove).toHaveBeenCalledWith('is-truncated');
  expect(card.classList.add).not.toHaveBeenCalled();
});

test('checkAllFieldTruncation handles card with no value element', () => {
  comp.gridLayoutExpansions = true;
  const card = {
    querySelector: () => null,
    classList: { add: jest.fn(), remove: jest.fn() },
  };
  comp.$el = { querySelectorAll: () => [card] };

  comp.checkAllFieldTruncation();

  expect(card.classList.remove).toHaveBeenCalledWith('is-truncated');
});

// showFieldValueDialog tests
test('showFieldValueDialog sets dialog state', () => {
  comp.showFieldValueDialog('source.ip', '192.168.1.1');

  expect(comp.fieldValueDialogKey).toBe('source.ip');
  expect(comp.fieldValueDialogValue).toBe('192.168.1.1');
  expect(comp.fieldValueDialogVisible).toBe(true);
});

// closeFieldValueDialog tests
test('closeFieldValueDialog hides dialog', () => {
  comp.fieldValueDialogVisible = true;

  comp.closeFieldValueDialog();

  expect(comp.fieldValueDialogVisible).toBe(false);
});
describe('addQueryToList', () => {
  const pushed = () => comp.$router[comp.$router.length - 1];

  beforeEach(() => {
    comp.$router.length = 0;
    comp.isAdvanced = () => false;
    comp.category = 'dashboards';
  });

  test('pushes the config route with the unmodified query', () => {
    comp.query = '* | groupby a "b&c" | x';
    comp.addQueryToList();
    expect(pushed()).toStrictEqual({
      name: 'config',
      query: {
        gridId: '',
        s: 'soc.config.server.client.dashboards.queries',
        'p.query': '* | groupby a "b&c" | x',
      },
    });
  });

  test('collapses control and separator characters and trims', () => {
    comp.query = 'a\nb\tc\vd e\u0085f';
    comp.addQueryToList();
    expect(pushed().query['p.query']).toBe('a b c d e f');
    comp.query = '* | groupby a ';
    comp.addQueryToList();
    expect(pushed().query['p.query']).toBe('* | groupby a');
  });

  test('replaces a control character followed by spaces as a run of characters, not a single space', () => {
    comp.query = 'a\n  b';
    comp.addQueryToList();
    // Only the control character is replaced; the spaces after it stay.
    expect(pushed().query['p.query']).toBe('a   b');
  });

  test('handles a missing query', () => {
    comp.query = undefined;
    comp.addQueryToList();
    expect(pushed().query['p.query']).toBe('');
  });

  test('uses the submitted query in the filter-only advanced view', () => {
    comp.isAdvanced = () => true;
    comp.showFullQuery = false;
    comp.query = 'submitted | groupby x';
    comp.querySearch = 'submitted';
    comp.queryRemainder = '| groupby x';
    comp.addQueryToList();
    expect(pushed().query['p.query']).toBe('submitted | groupby x');
  });

  test('targets each category setting', () => {
    comp.query = 'q';
    for (const category of ['hunt', 'dashboards', 'alerts', 'cases', 'detections']) {
      comp.category = category;
      comp.addQueryToList();
      expect(pushed().query.s).toBe('soc.config.server.client.' + category + '.queries');
    }
  });
});

describe('canAddQueryToList', () => {
  beforeEach(() => {
    comp.$root.isUserAdmin = () => true;
    comp.isAdvanced = () => false;
    comp.queries = [
      { name: 'Default', query: '*' },
      { name: 'By IP', query: '* | groupby source.ip' },
    ];
  });

  test('hidden when the query matches a saved query', () => {
    comp.query = '* | groupby source.ip';
    expect(comp.canAddQueryToList()).toBe(false);
  });

  test('shown when the query is not in the list', () => {
    comp.query = '* | groupby destination.ip';
    expect(comp.canAddQueryToList()).toBe(true);
  });

  test('compares the normalized query', () => {
    comp.query = '* | groupby source.ip\n';
    expect(comp.canAddQueryToList()).toBe(false);
    comp.queries.push({ name: 'Padded', query: ' * | groupby x ' });
    comp.query = '* | groupby x';
    expect(comp.canAddQueryToList()).toBe(false);
  });

  test('hidden for an empty or missing query', () => {
    comp.query = '   ';
    expect(comp.canAddQueryToList()).toBe(false);
    comp.query = undefined;
    expect(comp.canAddQueryToList()).toBe(false);
  });

  test('hidden for non-admins', () => {
    comp.$root.isUserAdmin = () => false;
    comp.query = '* | groupby destination.ip';
    expect(comp.canAddQueryToList()).toBe(false);
  });

  test('hidden while the query bar has unsubmitted edits', () => {
    comp.query = '* | groupby destination.ip';
    comp.queryAltered = true;
    expect(comp.canAddQueryToList()).toBe(false);
    comp.queryAltered = false;
    expect(comp.canAddQueryToList()).toBe(true);
  });

  test('shown again after the edited query is submitted', () => {
    comp.query = '* | groupby destination.ip';
    comp.queryAltered = true;
    comp.obtainQueryDetails();
    expect(comp.queryAltered).toBe(false);
    expect(comp.canAddQueryToList()).toBe(true);
  });
});
