// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('../test_common.js');
require('./grid.js');
require('./grid_eventshealth.js');
require('./grid_metrics.js');

const comp = getComponent("grid");

test('created', () => {
	comp.$root.initializeCharts = jest.fn();
	comp.created();
	expect(comp.$root.initializeCharts).toHaveBeenCalled();
});

test('updateStatus', () => {
	const status = { gridId: 'abc', grid: { eps: 12 }};

	expect(comp.gridEps).toBe(0);

	// Update for an alternate (non-selected) grid
	comp.updateStatus(status);
	expect(comp.gridEps).toBe(0);

	// Update for the selected grid
	comp.$root.selectedGridId = 'abc';
	comp.updateStatus(status);
	expect(comp.gridEps).toBe(12);
});

test('updateMetricsEnabled', () => {
	testUpdateMetricsEnabled(true, false, true, false, true, false, true);
	testUpdateMetricsEnabled(false, false, false, false, false, false, false);
	testUpdateMetricsEnabled(true, true, true, false, true, true, true);
	testUpdateMetricsEnabled(true, false, true, true, true, false, true);
	testUpdateMetricsEnabled(false, false, false, false, false, false, false);
	testUpdateMetricsEnabled(true, true, true, true, true, true, true);
});

function testUpdateMetricsEnabled(node1MetricsEnabled, node2MetricsEnabled, expectedMetricsEnabled, moreColumnsEnabled, node1HistoricalEnabled, node2HistoricalEnabled, expectedHistoricalEnabled) {
	const node1 = { metricsEnabled: node1MetricsEnabled, historicalMetricsEnabled: node1HistoricalEnabled };
	const node2 = { metricsEnabled: node2MetricsEnabled, historicalMetricsEnabled: node2HistoricalEnabled };
	comp.nodes = [node1, node2];
	comp.moreColumns = moreColumnsEnabled;

	comp.updateMetricsEnabled();

	expect(comp.metricsEnabled).toBe(expectedMetricsEnabled);
	expect(comp.historicalMetricsEnabled).toBe(expectedHistoricalEnabled);

	const validateColumn = (label, size, moreCols) => {
		const trans = comp.i18n[label];
		const column = comp.headers.find(function(item) {
			return item.title == trans;
		});
		if (!expectedMetricsEnabled || (moreCols && !moreColumnsEnabled)) {
			expect(column.align).toBe(' d-none');
		} else {
			expect(column.align).toBe(' d-none d-' + size + '-table-cell');
		}
	}

	validateColumn('eps', 'lg', false);
	validateColumn('memUsageAbbr', 'xl', false);
	validateColumn('diskUsageRootAbbr', 'xl', false);
	validateColumn('diskUsageNsmAbbr', 'xl', false);
	validateColumn('cpuUsageAbbr', 'xl', false);
	validateColumn('trafficManInAbbr', 'xl', false);
	validateColumn('trafficManOutAbbr', 'xl', false);
	validateColumn('trafficMonInAbbr', 'xl', true);
	validateColumn('trafficMonInDropsAbbr', 'xl', true);
	validateColumn('captureLossAbbr', 'xl', true);
	validateColumn('zeekLossAbbr', 'xl', true);
	validateColumn('suricataLossAbbr', 'xl', true);
	validateColumn('pcapRetentionAbbr', 'xl', true);
}

test('colorNodeStatus', () => {
	expect(comp.colorNodeStatus("ok")).toBe("success");
	expect(comp.colorNodeStatus("fault")).toBe("error");
	expect(comp.colorNodeStatus("fault", true)).toBe("warning");
	expect(comp.colorNodeStatus("unknown")).toBe("warning");
	expect(comp.colorNodeStatus("pending")).toBe("warning");
	expect(comp.colorNodeStatus("pending", true)).toBe("warning");
	expect(comp.colorNodeStatus("unknown", true)).toBe("warning");
	expect(comp.colorNodeStatus("restart", false)).toBe("info");
	expect(comp.colorNodeStatus("restart", true)).toBe("info");
});

test('colorContainerDetails', () => {
	expect(comp.colorContainerDetails("Up 2 hours")).toBe("normal");
	expect(comp.colorContainerDetails("Up 3 minutes")).toBe("info");
	expect(comp.colorContainerDetails("Up 5 seconds", true)).toBe("warning");
	expect(comp.colorContainerDetails("Up Less than a second", true)).toBe("warning");
});

test('formatLinearColor', () => {
	expect(comp.formatLinearColor(0, 1, 2, 3)).toBe("success");
	expect(comp.formatLinearColor(0.99, 1, 2, 3)).toBe("success");
	expect(comp.formatLinearColor(1.0, 1, 2, 3)).toBe("info");
	expect(comp.formatLinearColor(1.99, 1, 2, 3)).toBe("info");
	expect(comp.formatLinearColor(2.0, 1, 2, 3)).toBe("warning");
	expect(comp.formatLinearColor(2.99, 1, 2, 3)).toBe("warning");
	expect(comp.formatLinearColor(3.0, 1, 2, 3)).toBe("error");
	expect(comp.formatLinearColor(5, 1, 2, 3)).toBe("error");
});

test('iconNodeStatus', () => {
	expect(comp.iconNodeStatus("fault")).toBe("fa-triangle-exclamation");
	expect(comp.iconNodeStatus("pending")).toBe("fa-circle-exclamation");
	expect(comp.iconNodeStatus("ok")).toBe("fa-circle-check");
	expect(comp.iconNodeStatus("other")).toBe("fa-circle-question");
	expect(comp.iconNodeStatus("restart")).toBe("fa-circle-info");
});

test('colorContainerStatus', () => {
	expect(comp.colorContainerStatus("running")).toBe("success");
	expect(comp.colorContainerStatus("broken")).toBe("error");
});

test('formatNode', () => {
	node = {
		processJson: '{"containers": [{ "Name": "a" },{ "Name": "c" },{ "Name": "b" }]}',
		role: 'standalone',
	}

	node = comp.formatNode(node);

	expect(node.containers).toStrictEqual([{"Name": "a"}, {"Name": "b"}, {"Name": "c"}]);
});

test('formatNode_MissingContainers', () => {
	node = {
		processJson: '{}',
		role: 'standalone',
	}

	node = comp.formatNode(node);

	expect(node.containers).toStrictEqual([]);
});

test('testConfirmDialog', () => {
	expect(comp.gridMemberTestConfirmDialog).toBe(false);
	expect(comp.selectedNode).toBe(null);

	const testNode = { id: 't2', role: '', gridId: ''};
	comp.showTestConfirm(testNode);
	expect(comp.gridMemberTestConfirmDialog).toBe(true);
	expect(comp.selectedNode).toBe(testNode);

	comp.hideTestConfirm();
	expect(comp.gridMemberTestConfirmDialog).toBe(false);
	expect(comp.selectedNode).toBe(null);
});

test('canTest', () => {
	const node = {};
	expect(comp.canTest(node)).toBe(false);

	node['keywords'] = "Foo Bar";
	expect(comp.canTest(node)).toBe(false);

	node['keywords'] = "Foo Sensor Bar";
	comp.$root.user = { roles: ['superuser'] };
	expect(comp.canTest(node)).toBe(true);

	// Case: Admin user, but node is not a sensor
	node['keywords'] = "Foo Bar";
	expect(comp.canTest(node)).toBe(false);

	// Case: Non-admin user, but node is a sensor
	node['keywords'] = "Foo Sensor Bar";
	comp.$root.user = { roles: ['user'] };
	expect(comp.canTest(node)).toBe(false);
});


test('testRestartConfirmDialog', () => {
	expect(comp.gridMemberRestartConfirmDialog).toBe(false);
	expect(comp.selectedNode).toBe(null);

	const testNode = { id: 't2', role: '', gridId: ''};
	comp.showRestartConfirm(testNode);
	expect(comp.gridMemberRestartConfirmDialog).toBe(true);
	expect(comp.selectedNode).toStrictEqual(testNode);

	comp.hideRestartConfirm();
	expect(comp.gridMemberRestartConfirmDialog).toBe(false);
	expect(comp.selectedNode).toBe(null);
});

test('testUploadDialog', () => {
	expect(comp.gridMemberUploadConfirmDialog).toBe(false);
	expect(comp.selectedNode).toBe(null);

	const node = { keywords: 'Sensor Manager'};

	comp.showUploadConfirm(node);
	expect(comp.gridMemberUploadConfirmDialog).toBe(true);
	expect(comp.selectedNode).toBe(node);

	comp.hideUploadConfirm();
	expect(comp.gridMemberUploadConfirmDialog).toBe(false);
	expect(comp.selectedNode).toBe(null);
});

test('canUpload', () => {
	const node = {};

	const table = [
		{ keywords: "", canUploadPCAP: false, canUploadEvtx: false, accept: '' },
		{ keywords: "Foo Bar", canUploadPCAP: false, canUploadEvtx: false, accept: '' },
		{ keywords: "Foo Sensor Bar", canUploadPCAP: true, canUploadEvtx: false, accept: '.pcap' },
		{ keywords: "Foo Import Bar", canUploadPCAP: true, canUploadEvtx: false, accept: '.pcap' },
		{ keywords: "Foo Manager Bar", canUploadPCAP: false, canUploadEvtx: true, accept: '.evtx' },
		{ keywords: "Foo Sensor Manager Bar", canUploadPCAP: true, canUploadEvtx: true, accept: '.pcap,.evtx' },
	];

	expect(comp.selectedNode).toBe(null);
	expect(comp.pickUploadDialogAccept()).toBe('*.*');

	table.forEach((t) => {
		node['keywords'] = t.keywords;

		expect(comp.canUploadPCAP(node)).toBe(t.canUploadPCAP);
		expect(comp.canUploadEvtx(node)).toBe(t.canUploadEvtx);
		expect(comp.canUpload(node)).toBe(t.canUploadPCAP || t.canUploadEvtx);

		comp.selectedNode = node;
		expect(comp.pickUploadDialogAccept()).toBe(t.accept);

		if (t.canUploadPCAP || t.canUploadEvtx) {
			const title = comp.pickUploadDialogTitle();
			if (t.canUploadPCAP) {
				expect(title).toMatch('PCAP');
			} else {
				expect(title).not.toMatch('PCAP');
			}

			if (t.canUploadEvtx) {
				expect(title).toMatch('EVTX');
			} else {
				expect(title).not.toMatch('EVTX');
			}
		}
	});
});

test('canNotUploadPCAPToHeavyNode', () => {
	const node = { role: 'so-heavynode', keywords: 'Sensor' }
	expect(comp.canUploadPCAP(node)).toBe(false);
});

test('canConfigureMaxUploadSize', () => {
	const skip = comp.loadData;

	comp.loadData = () => {};

	let params = {};
	const orig = comp.maxUploadSizeBytes;

	comp.initGrid(params);
	expect(comp.maxUploadSizeBytes).toBe(orig);

	params = { maxUploadSize: 0 };
	comp.initGrid(params);
	expect(comp.maxUploadSizeBytes).toBe(orig);

	params = { maxUploadSize: 100 * 1024 * 1024 };
	comp.initGrid(params);
	expect(comp.maxUploadSizeBytes).toBe(params.maxUploadSize);

	comp.loadData = skip;
});

test('gridMemberTest', async () => {
	resetPapi();
	const mock = mockPapi("post");
	comp.selectedNode = { id: 'fwd01', role: 'so-sensor', gridId: ''};
	await comp.gridMemberTest();
	expect(mock).toHaveBeenCalledWith('gridmembers/fwd01_sensor/test', null, {params: { gridId: ''}});
});

test('gridMemberRestart', async () => {
	resetPapi();
	const mock = mockPapi("post");
	comp.selectedNode = { id: 'fwd01', role: 'so-sensor', gridId: 'abc'};
	await comp.gridMemberRestart();
	expect(mock).toHaveBeenCalledWith('gridmembers/fwd01_sensor/restart', null, {params: { gridId: 'abc'}});
});

test('hasEventstore', () => {
	var item = {containers: [{Name: 'so-something'}, {Name: 'so-elasticsearch'}, {Name: 'so-another'}]};
	expect(comp.hasEventstore(item)).toBe(true);

	item = {containers: [{Name: 'so-something'}, {Name: 'so-nope'}, {Name: 'so-another'}]};
	expect(comp.hasEventstore(item)).toBe(false);
});

test('hasMetricstore', () => {
	var item = {containers: [{Name: 'so-something'}, {Name: 'so-influxdb'}, {Name: 'so-another'}]};
	expect(comp.hasMetricstore(item)).toBe(true);

	item = {containers: [{Name: 'so-something'}, {Name: 'so-nope'}, {Name: 'so-another'}]};
	expect(comp.hasMetricstore(item)).toBe(false);
});

test('hasQueuestore', () => {
	var item = {containers: [{Name: 'so-something'}, {Name: 'so-redis'}, {Name: 'so-another'}]};
	expect(comp.hasQueuestore(item)).toBe(true);

	item = {containers: [{Name: 'so-something'}, {Name: 'so-nope'}, {Name: 'so-another'}]};
	expect(comp.hasQueuestore(item)).toBe(false);
});

test('hasSuri', () => {
	var item = {containers: [{Name: 'so-something'}, {Name: 'so-suricata'}, {Name: 'so-another'}]};
	expect(comp.hasSuri(item)).toBe(true);

	item = {containers: [{Name: 'so-something'}, {Name: 'so-nope'}, {Name: 'so-another'}]};
	expect(comp.hasQueuestore(item)).toBe(false);
});

test('hasZeek', () => {
	var item = {containers: [{Name: 'so-something'}, {Name: 'so-zeek'}, {Name: 'so-another'}]};
	expect(comp.hasZeek(item)).toBe(true);

	item = {containers: [{Name: 'so-something'}, {Name: 'so-nope'}, {Name: 'so-another'}]};
	expect(comp.hasQueuestore(item)).toBe(false);
});

test('setInterval and clearInterval', () => {
  jest.useFakeTimers();
  const setIntervalSpy = jest.spyOn(window, 'setInterval');
  const clearIntervalSpy = jest.spyOn(window, 'clearInterval');
  const loadDataSpy = jest.spyOn(comp, 'loadData').mockImplementation(() => {});

  comp.initGrid({});
  expect(setIntervalSpy).toHaveBeenCalledTimes(1);
  expect(setIntervalSpy).toHaveBeenCalledWith(comp.checkStaleness, 30000);

  comp.unmounted();
  expect(clearIntervalSpy).toHaveBeenCalledTimes(1);
  expect(clearIntervalSpy).toHaveBeenCalledWith(comp.stalenessInterval);

  setIntervalSpy.mockRestore();
  clearIntervalSpy.mockRestore();
  loadDataSpy.mockRestore();
});

test('saveLocalSettings', () => {
  comp.sortBy = [{ key: 'model', order: 'desc' }];
  comp.itemsPerPage = 50;
  comp.saveLocalSettings();
  expect(localStorage['settings.grid.sortBy']).toBe('model');
  expect(localStorage['settings.grid.sortDesc']).toBe('desc');
  expect(localStorage['settings.grid.itemsPerPage']).toBe('50');
});

test('loadLocalSettings', () => {
  localStorage['settings.grid.sortBy'] = 'role';
  localStorage['settings.grid.sortDesc'] = 'asc';
  localStorage['settings.grid.itemsPerPage'] = '250';
  comp.loadLocalSettings();
  expect(comp.sortBy).toEqual([{ key: 'role', order: 'asc' }]);
  expect(comp.itemsPerPage).toBe(250);
});

test('loadLocalSettings_defaults', () => {
  delete localStorage['settings.grid.sortBy'];
  delete localStorage['settings.grid.itemsPerPage'];
  comp.sortBy = [{ key: 'id', order: 'asc' }];
  comp.itemsPerPage = 10;
  comp.loadLocalSettings();
  expect(comp.sortBy).toEqual([{ key: 'id', order: 'asc' }]);
  expect(comp.itemsPerPage).toBe(10);
});


test('showNodeMetrics', () => {
	comp.$root.papi.get = jest.fn().mockResolvedValue({ data: {} });
	comp.$root.getColor = jest.fn().mockReturnValue('#123456');

	expect(comp.activeTab).toBe('nodes');
	comp.showNodeMetrics('host123');
	expect(comp.activeTab).toBe('metrics');
	expect(comp.metricsNodeId).toBe('host123');
});

test('refresh on nodes tab', () => {
	comp.loadData = jest.fn();
	comp.loadHistoricalMetrics = jest.fn();
	comp.activeTab = 'nodes';

	comp.refresh();

	expect(comp.loadData).toHaveBeenCalled();
	expect(comp.loadHistoricalMetrics).not.toHaveBeenCalled();
});

test('refresh on metrics tab', () => {
	comp.loadData = jest.fn();
	comp.loadHistoricalMetrics = jest.fn();
	comp.activeTab = 'metrics';

	comp.refresh();

	expect(comp.loadData).toHaveBeenCalled();
	expect(comp.loadHistoricalMetrics).toHaveBeenCalledWith(true);
});

// Must run before the zone watcher tests, which replace saveTimezone with a mock.
test('saveTimezone', () => {
	const origZone = comp.zone;
	comp.zone = 'Foo/Bar';
	comp.saveTimezone();
	comp.zone = origZone;
	expect(comp.$root.getZone()).toBe('Foo/Bar');
	localStorage.removeItem('timezone');
});

test('zone watcher on nodes tab', () => {
	comp.saveTimezone = jest.fn();
	comp.loadHistoricalMetrics = jest.fn();
	comp.activeTab = 'nodes';

	comp.watch.zone.call(comp, 'America/New_York');

	expect(comp.saveTimezone).toHaveBeenCalled();
	expect(comp.loadHistoricalMetrics).not.toHaveBeenCalled();
});

test('zone watcher on metrics tab', () => {
	comp.saveTimezone = jest.fn();
	comp.loadHistoricalMetrics = jest.fn();
	comp.activeTab = 'metrics';

	comp.watch.zone.call(comp, 'America/New_York');

	expect(comp.saveTimezone).toHaveBeenCalled();
	expect(comp.loadHistoricalMetrics).toHaveBeenCalledWith(true);
});

test('generateContainerLink builds the range in the chosen zone, not the browser zone', () => {
	// Browser in US/Eastern at 11:34 local, which is 16:34 UTC.
	moment.tz.setDefault('America/New_York');
	jest.useFakeTimers().setSystemTime(new Date('2026-12-16T16:34:00.000Z'));
	const origZone = comp.zone;
	comp.zone = 'UTC';

	const link = comp.generateContainerLink({ gridId: 'grid1' }, { Name: 'so-soc' });
	const linkNoGrid = comp.generateContainerLink({}, { Name: 'so-soc' });
	comp.zone = origZone;
	jest.useRealTimers();
	moment.tz.setDefault('UTC');

	expect(link.name).toBe('hunt');
	expect(link.query.t).toBe('2026/12/16 03:34:00 PM - 2026/12/16 04:34:00 PM');
	expect(link.query.z).toBe('UTC');
	expect(link.query.gridId).toBe('grid1');
	expect(linkNoGrid.query.gridId).toBeUndefined();
});

test('getMetricsContainerItems filters by metricsNodeId', () => {
	comp.nodes = [
		{ id: 'host1', containers: [{ Name: 'so-zeek' }, { Name: 'so-suricata' }] },
		{ id: 'host2', containers: [{ Name: 'so-elasticsearch' }, { Name: 'so-suricata' }] }
	];

	// All Hosts
	comp.metricsNodeId = '';
	let items = comp.getMetricsContainerItems();
	expect(items.map(i => i.value)).toEqual(['all', 'so-elasticsearch', 'so-suricata', 'so-zeek']);

	// Host 1 selected
	comp.metricsNodeId = 'host1';
	items = comp.getMetricsContainerItems();
	expect(items.map(i => i.value)).toEqual(['all', 'so-suricata', 'so-zeek']);

	// Host 2 selected
	comp.metricsNodeId = 'host2';
	items = comp.getMetricsContainerItems();
	expect(items.map(i => i.value)).toEqual(['all', 'so-elasticsearch', 'so-suricata']);
});

test('metricsNodeId watcher resets metricsContainerId if container not on selected host', () => {
	comp.nodes = [
		{ id: 'host1', containers: [{ Name: 'so-zeek' }] },
		{ id: 'host2', containers: [{ Name: 'so-elasticsearch' }] }
	];
	comp.updateRoute = jest.fn();

	comp.metricsNodeId = 'host2';
	comp.metricsContainerId = 'so-elasticsearch';

	// Change host to host1 where so-elasticsearch does not exist
	comp.metricsNodeId = 'host1';
	comp.watch.metricsNodeId.call(comp);

	expect(comp.metricsContainerId).toBe('all');
	expect(comp.updateRoute).toHaveBeenCalled();
});

test('alarmsEnabled requires historicalMetricsEnabled', () => {
	comp.historicalMetricsEnabled = true;
	expect(comp.alarmsEnabled()).toBe(true);

	comp.historicalMetricsEnabled = false;
	expect(comp.alarmsEnabled()).toBe(false);
});

test('isAnyAlarmActive delegates to $root.isAlarmActive', () => {
	comp.$root.selectedGridId = 'subgrid-1';
	comp.$root.isAlarmActive = jest.fn(() => true);
	expect(comp.isAnyAlarmActive()).toBe(true);
	expect(comp.$root.isAlarmActive).toHaveBeenCalledWith('subgrid-1');

	comp.$root.isAlarmActive = jest.fn(() => false);
	expect(comp.isAnyAlarmActive()).toBe(false);
	expect(comp.$root.isAlarmActive).toHaveBeenCalledWith('subgrid-1');
});

test('updateMetricsEnabled switches back to nodes tab if activeTab is metrics or alarms and tabs disabled', () => {
	comp.nodes = [{ id: 'node-1', metricsEnabled: false, historicalMetricsEnabled: false }];

	comp.activeTab = 'metrics';
	comp.updateMetricsEnabled();
	expect(comp.activeTab).toBe('nodes');

	comp.activeTab = 'alarms';
	comp.updateMetricsEnabled();
	expect(comp.activeTab).toBe('nodes');

	comp.nodes = [{ id: 'node-1', metricsEnabled: true, historicalMetricsEnabled: true }];
	comp.activeTab = 'metrics';
	comp.updateMetricsEnabled();
	expect(comp.activeTab).toBe('metrics');

	comp.activeTab = 'alarms';
	comp.updateMetricsEnabled();
	expect(comp.activeTab).toBe('alarms');
});

test('updateMetricsEnabled resets metricsNodeId if node is not in current grid nodes', () => {
	comp.nodes = [{ id: 'node-2', metricsEnabled: true, historicalMetricsEnabled: true }];
	comp.metricsNodeId = 'node-1';

	comp.updateMetricsEnabled();

	expect(comp.metricsNodeId).toBe('');
});

test('route watch reloads alarmsManager when activeTab is alarms and grid changes', async () => {
	const origLoadUrlParameters = comp.loadUrlParameters;
	const origLoadData = comp.loadData;
	const loadDataMock = jest.fn();
	comp.$refs = {
		alarmsManager: {
			loadData: loadDataMock,
		},
	};
	comp.loadUrlParameters = jest.fn(() => {
		comp.activeTab = 'alarms';
	});
	comp.loadData = jest.fn(async () => {
		comp.nodes = [{ id: 'node-1', metricsEnabled: true, historicalMetricsEnabled: true }];
		comp.updateMetricsEnabled();
	});

	try {
		await comp.watch['$route'].call(comp, { path: '/grid', query: { tab: 'alarms', gridId: 'grid2' } }, { path: '/grid', query: { tab: 'alarms', gridId: 'grid1' } });
		expect(loadDataMock).toHaveBeenCalled();
	} finally {
		comp.loadUrlParameters = origLoadUrlParameters;
		comp.loadData = origLoadData;
	}
});

test('route watch does not reload alarmsManager on grid change when on nodes tab', async () => {
	const origLoadUrlParameters = comp.loadUrlParameters;
	const origLoadData = comp.loadData;
	const loadDataMock = jest.fn();
	comp.$refs = {
		alarmsManager: {
			loadData: loadDataMock,
		},
	};
	comp.loadUrlParameters = jest.fn(() => {
		comp.activeTab = 'nodes';
	});
	comp.loadData = jest.fn(async () => {
		comp.nodes = [{ id: 'node-1', metricsEnabled: true, historicalMetricsEnabled: true }];
		comp.updateMetricsEnabled();
	});

	try {
		await comp.watch['$route'].call(comp, { path: '/grid', query: { tab: 'nodes', gridId: 'grid2' } }, { path: '/grid', query: { tab: 'nodes', gridId: 'grid1' } });
		expect(loadDataMock).not.toHaveBeenCalled();
	} finally {
		comp.loadUrlParameters = origLoadUrlParameters;
		comp.loadData = origLoadData;
	}
});

test('updateRoute preserves gridId query parameter if present', () => {
	comp.updateRoute = global.routes.find(r => r.name === 'grid').component.methods.updateRoute;
	comp.$router.replace = jest.fn().mockResolvedValue({});
	comp.$route.query = { tab: 'nodes', gridId: 'subgrid-1' };
	comp.activeTab = 'metrics';
	comp.metricsNodeId = '';
	comp.metricsContainerId = 'all';
	comp.metricsTimeRange = '1h';
	comp.metricsAutoRefresh = 0;

	comp.updateRoute();
	expect(comp.$router.replace).toHaveBeenCalledWith({
		name: 'grid',
		query: {
			gridId: 'subgrid-1',
			tab: 'metrics',
			host: '',
			container: 'all',
			timeRange: '1h',
			autoRefresh: 0,
		},
	});
});

test('addAlarm delegates to alarmsManager.showAddAlarm', () => {
	const showAddAlarm = jest.fn();
	comp.$refs = {
		alarmsManager: {
			showAddAlarm,
		},
	};
	comp.addAlarm();
	expect(showAddAlarm).toHaveBeenCalled();
});

test('onAlarmDeleted calls $root.onAlarmDelete with gridId', () => {
	comp.$root.selectedGridId = 'subgrid-1';
	comp.$root.onAlarmDelete = jest.fn();
	comp.onAlarmDeleted({ id: 'alarm-1' });
	expect(comp.$root.onAlarmDelete).toHaveBeenCalledWith({ alarmId: 'alarm-1', gridId: 'subgrid-1' });

	comp.onAlarmDeleted(null);
	comp.onAlarmDeleted({});
	expect(comp.$root.onAlarmDelete).toHaveBeenCalledTimes(1);
});

test('refresh reloads alarmsManager when activeTab is alarms', () => {
	const loadData = jest.fn();
	comp.$refs = {
		alarmsManager: {
			loadData,
		},
	};
	comp.activeTab = 'alarms';
	comp.refresh();
	expect(loadData).toHaveBeenCalled();
});

test('loadUrlParameters parses tab=alarms and tab=metrics with nodeId', () => {
	comp.$route = {
		query: {
			tab: 'alarms',
		},
	};
	comp.loadUrlParameters();
	expect(comp.activeTab).toBe('alarms');

	comp.$route = {
		query: {
			tab: 'metrics',
			nodeId: 'sensor-1',
		},
	};
	comp.loadUrlParameters();
	expect(comp.activeTab).toBe('metrics');
	expect(comp.metricsNodeId).toBe('sensor-1');
});




test('mon drops header, cell and card bind trafficMonInDropsPps', () => {
	const fs = require('fs');
	const path = require('path');

	const header = comp.headers.find(h => h.title == comp.i18n.trafficMonInDropsAbbr);
	expect(header.value).toBe('trafficMonInDropsPps');

	const html = fs.readFileSync(path.join(__dirname, '../../pages/grid.html'), 'utf8');
	const lines = html.split('\n');
	const cell = lines.find(line => line.includes("'nodeTrafficMonInDrops_' + item.id"));
	const card = lines.find(line => line.includes('id="node_trafficMonInDrops"'));
	expect(cell).toContain('formatDecimal1(item.' + header.value + ') }} {{ i18n.pps }}');
	expect(card).toContain('formatDecimal1(item.' + header.value + ') }} {{ i18n.pps }}');
	expect(html).not.toContain('trafficMonDropsMbs');
	expect(html).not.toContain('trafficMonInDropsMbs');
});

test('packets per second i18n keys', () => {
	const en = global.i18n.getLocalizedTranslations('en-US');
	expect(en.pps).toBe('packets/s');
	expect(en.unitPps).toBe('Unit: packets/s');
});

test('addRecommendedAlarms closes Options, switches to the Alarms tab and opens the recommended alarms', () => {
	const showAddRecommended = jest.fn();
	comp.$refs = { alarmsManager: { showAddRecommended } };
	comp.showOptionsDialog = true;
	comp.activeTab = 'nodes';

	const optionsHeader = document.createElement('button');
	optionsHeader.id = 'gridOptionsHeader';
	document.body.appendChild(optionsHeader);

	try {
		comp.addRecommendedAlarms();

		expect(comp.showOptionsDialog).toBe(false);
		expect(comp.activeTab).toBe('alarms');
		expect(showAddRecommended).toHaveBeenCalledTimes(1);
		expect(showAddRecommended).toHaveBeenCalledWith(optionsHeader);
	} finally {
		optionsHeader.remove();
	}
});

test('addRecommendedAlarms waits one more tick for the alarms manager', () => {
	const showAddRecommended = jest.fn();
	const originalNextTick = comp.$nextTick;
	const ticks = [];
	comp.$nextTick = (fn) => ticks.push(fn);
	comp.$refs = {};

	comp.addRecommendedAlarms();
	ticks.shift()();
	expect(showAddRecommended).not.toHaveBeenCalled();
	comp.$refs = { alarmsManager: { showAddRecommended } };
	ticks.shift()();
	expect(showAddRecommended).toHaveBeenCalledTimes(1);

	comp.$root.log = jest.fn();
	comp.$refs = {};
	comp.addRecommendedAlarms();
	ticks.shift()();
	ticks.shift()();
	expect(ticks).toHaveLength(0);
	expect(comp.$root.log).toHaveBeenCalled();

	comp.$nextTick = originalNextTick;
});

test('showRecommendedAlarmsButton requires an admin, alarms enabled and recommended alarms', () => {
	const originalParameters = comp.$root.parameters;
	const originalIsUserAdmin = comp.isUserAdmin;
	const originalAlarmsEnabled = comp.alarmsEnabled;
	comp.$root.parameters = { grid: { recommendedAlarms: [{ name: 'Root Disk Usage' }] } };

	comp.isUserAdmin = true;
	comp.alarmsEnabled = true;
	expect(comp.showRecommendedAlarmsButton()).toBe(true);

	comp.isUserAdmin = false;
	expect(comp.showRecommendedAlarmsButton()).toBe(false);

	comp.isUserAdmin = true;
	comp.alarmsEnabled = false;
	expect(comp.showRecommendedAlarmsButton()).toBe(false);

	comp.alarmsEnabled = true;
	comp.$root.parameters = { grid: { recommendedAlarms: [] } };
	expect(comp.showRecommendedAlarmsButton()).toBe(false);
	comp.$root.parameters = { grid: {} };
	expect(comp.showRecommendedAlarmsButton()).toBe(false);
	comp.$root.parameters = { grid: { recommendedAlarms: [{ name: '   ' }] } };
	expect(comp.showRecommendedAlarmsButton()).toBe(false);
	comp.$root.parameters = { grid: { recommendedAlarms: [{ name: 42 }] } };
	expect(comp.showRecommendedAlarmsButton()).toBe(false);
	comp.$root.parameters = { grid: { recommendedAlarms: [null] } };
	expect(comp.showRecommendedAlarmsButton()).toBe(false);
	comp.$root.parameters = { grid: { recommendedAlarms: [{}] } };
	expect(comp.showRecommendedAlarmsButton()).toBe(false);
	comp.$root.parameters = { grid: { recommendedAlarms: 'not-a-list' } };
	expect(comp.showRecommendedAlarmsButton()).toBe(false);
	comp.$root.parameters = { grid: { recommendedAlarms: [{ name: '  ' }, { name: 'CPU' }] } };
	expect(comp.showRecommendedAlarmsButton()).toBe(true);

	comp.$root.parameters = originalParameters;
	comp.isUserAdmin = originalIsUserAdmin;
	comp.alarmsEnabled = originalAlarmsEnabled;
});

test('onAlarmSaved clears the saved alarm attention states for the selected subgrid', () => {
	const originalSelectedGridId = comp.$root.selectedGridId;
	comp.$root.selectedGridId = 'subgrid-1';
	comp.$root.onAlarmStatesReset = jest.fn();

	comp.onAlarmSaved({ id: 'a1' });
	expect(comp.$root.onAlarmStatesReset).toHaveBeenCalledTimes(1);
	expect(comp.$root.onAlarmStatesReset).toHaveBeenCalledWith({ alarmId: 'a1', gridId: 'subgrid-1' });

	comp.onAlarmSaved();
	comp.onAlarmSaved({ name: 'new alarm' });
	comp.$root.selectedGridId = '';
	comp.onAlarmSaved({ id: 'a1' });
	expect(comp.$root.onAlarmStatesReset).toHaveBeenCalledTimes(1);

	comp.$root.selectedGridId = originalSelectedGridId;
});

test('grid template wires alarm-saved beside alarm-deleted on the alarms manager', () => {
	const fs = require('fs');
	const path = require('path');
	const html = fs.readFileSync(path.join(__dirname, '../../pages/grid.html'), 'utf8');

	expect(html).toContain('@alarm-saved="onAlarmSaved" @alarm-deleted="onAlarmDeleted"');
});

test('grid template wires the recommended alarms button', () => {
	const fs = require('fs');
	const path = require('path');
	const html = fs.readFileSync(path.join(__dirname, '../../pages/grid.html'), 'utf8');

	expect(html).toContain('v-if="showRecommendedAlarmsButton()"');
	expect(html).toContain('data-aid="grid_options_recommended_alarms"');
	expect(html).toContain('data-aid="grid_options_add_recommended_alarms_button"');
	expect(html).toContain('@click="addRecommendedAlarms()"');
	expect(html).toContain('{{ i18n.alarmAddRecommended }}');
	expect(html).toContain('{{ i18n.gridOptionsRecommendedAlarmsHint }}');
	expect(html).toContain('id="gridOptionsHeader"');
});
