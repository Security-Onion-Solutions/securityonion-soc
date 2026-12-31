// Copyright 2026 Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package postgresmetrics

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/security-onion-solutions/securityonion-soc/db"
	"github.com/security-onion-solutions/securityonion-soc/licensing"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/rbac"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/server/modules/postgresmetrics/database"
	"github.com/security-onion-solutions/securityonion-soc/web"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAlarmstore_TriggerNotificationFields(t *testing.T) {
	defer licensing.Shutdown()
	licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")

	fakeNotifier := &server.FakeNotifier{}
	srv := &server.Server{
		Notifier: fakeNotifier,
	}
	store := NewAlarmstore(srv, nil)

	alarm := &model.Alarm{
		ID:              "alarm-triggered-test",
		Name:            "CPU High",
		Metric:          "cpu",
		Operator:        "gt",
		Threshold:       "80",
		Severity:        "high",
		ClearedSeverity: "info",
	}

	ctx := context.Background()

	// 1. Trigger alarm notification -> Triggered must be "true"
	store.triggerAlarmNotification(ctx, alarm, "node-1", "95", 120)
	require.Len(t, fakeNotifier.InputPayloads, 1)
	assert.Equal(t, "true", fakeNotifier.InputPayloads[0].Fields["Triggered"])
	assert.NotContains(t, fakeNotifier.InputPayloads[0].Fields, "Status")
	gridLink := map[string]string{model.NotificationLinkGrid: "/#/grid?tab=metrics&nodeId=node-1"}
	assert.Equal(t, gridLink, fakeNotifier.InputPayloads[0].Links)

	// 2. Trigger cleared notification -> Triggered must be "false"
	store.triggerClearedNotification(ctx, alarm, "node-1", "45", 300)
	require.Len(t, fakeNotifier.InputPayloads, 2)
	assert.Equal(t, "false", fakeNotifier.InputPayloads[1].Fields["Triggered"])
	assert.NotContains(t, fakeNotifier.InputPayloads[1].Fields, "Status")
	assert.Equal(t, gridLink, fakeNotifier.InputPayloads[1].Links)
}

type stateRow struct {
	state *model.AlarmState
}

func (r *stateRow) Scan(dest ...any) error {
	if r.state == nil {
		return errors.New("no rows in result set")
	}
	*dest[0].(*string) = r.state.AlarmID
	*dest[1].(*string) = r.state.NodeID
	*dest[2].(*string) = r.state.Status
	*dest[3].(*string) = r.state.CurrentValue
	*dest[4].(*string) = r.state.Threshold
	*dest[5].(*string) = r.state.Operator
	*dest[6].(*string) = r.state.Metric
	*dest[7].(*string) = r.state.MetricKey
	*dest[8].(**time.Time) = r.state.TriggeredAt
	*dest[9].(**time.Time) = r.state.ClearedAt
	*dest[10].(**time.Time) = r.state.FirstBreachedAt
	*dest[11].(*int) = r.state.DurationActiveSeconds
	*dest[12].(*time.Time) = r.state.LastEvaluated
	*dest[13].(*time.Time) = r.state.UpdatedAt
	return nil
}

type emptyRows struct{}

func (r *emptyRows) Close()                 {}
func (r *emptyRows) Err() error             { return nil }
func (r *emptyRows) Next() bool             { return false }
func (r *emptyRows) Scan(...any) error      { return nil }
func (r *emptyRows) Values() ([]any, error) { return nil, nil }

type stateDB struct {
	lock      sync.Mutex
	states    map[string]*model.AlarmState
	deleteErr error
	onGet     func()
}

func newStateDB(states ...*model.AlarmState) *stateDB {
	sdb := &stateDB{states: make(map[string]*model.AlarmState)}
	for _, state := range states {
		sdb.states[state.AlarmID+"/"+state.NodeID] = state
	}
	return sdb
}

func (sdb *stateDB) get(alarmID, nodeID string) *model.AlarmState {
	sdb.lock.Lock()
	defer sdb.lock.Unlock()
	return sdb.states[alarmID+"/"+nodeID]
}

func (sdb *stateDB) Exec(ctx context.Context, sql string, args ...any) error {
	sdb.lock.Lock()
	defer sdb.lock.Unlock()
	if strings.Contains(sql, "DELETE FROM alarm_states") {
		if sdb.deleteErr != nil {
			return sdb.deleteErr
		}
		for id, state := range sdb.states {
			if state.AlarmID == args[0].(string) {
				delete(sdb.states, id)
			}
		}
		return nil
	}
	state := &model.AlarmState{
		AlarmID:               args[0].(string),
		NodeID:                args[1].(string),
		Status:                args[2].(string),
		CurrentValue:          args[3].(string),
		Threshold:             args[4].(string),
		Operator:              args[5].(string),
		Metric:                args[6].(string),
		MetricKey:             args[7].(string),
		TriggeredAt:           args[8].(*time.Time),
		ClearedAt:             args[9].(*time.Time),
		FirstBreachedAt:       args[10].(*time.Time),
		DurationActiveSeconds: args[11].(int),
		LastEvaluated:         args[12].(time.Time),
		UpdatedAt:             args[13].(time.Time),
	}
	sdb.states[state.AlarmID+"/"+state.NodeID] = state
	return nil
}

func (sdb *stateDB) QueryRow(ctx context.Context, sql string, args ...any) db.Row {
	if sdb.onGet != nil {
		sdb.onGet()
	}
	state := sdb.get(args[0].(string), args[1].(string))
	if state != nil {
		copied := *state
		state = &copied
	}
	return &stateRow{state: state}
}

func (sdb *stateDB) Query(ctx context.Context, sql string, args ...any) (db.Rows, error) {
	return &emptyRows{}, nil
}
func (sdb *stateDB) Begin(ctx context.Context) (db.Tx, error)                      { return nil, nil }
func (sdb *stateDB) Migrate(ctx context.Context, fs embed.FS, module string) error { return nil }
func (sdb *stateDB) Close()                                                        {}

type nodeDatastore struct {
	server.Datastore
	nodes []*model.Node
}

func (f *nodeDatastore) GetNodes(ctx context.Context) []*model.Node {
	return f.nodes
}

func newEvalStore(t *testing.T, alarms []model.Alarm, nodes []*model.Node, metrics server.Metrics, sdb *stateDB) (*AlarmstoreImpl, *server.FakeNotifier) {
	alarmsJSON, err := json.Marshal(alarms)
	require.NoError(t, err)
	notifier := &server.FakeNotifier{}
	srv := &server.Server{
		Configstore: server.NewMemConfigStore([]*model.Setting{{Id: ConfigSettingPostgresMetricsAlarms, Value: string(alarmsJSON)}}),
		Authorizer:  &rbac.FakeAuthorizer{Authorized: true},
		Notifier:    notifier,
		Datastore:   &nodeDatastore{nodes: nodes},
		Metrics:     metrics,
	}
	return NewAlarmstore(srv, database.New(sdb)), notifier
}

func reportedMetrics(reported map[string][]string) *PostgresMetrics {
	pm := NewPostgresMetrics(nil)
	for host, keys := range reported {
		for _, key := range keys {
			pm.recordReported(host, key)
		}
	}
	return pm
}

func testAlarm(id, metric, key, operator, threshold string) model.Alarm {
	return model.Alarm{
		ID:        id,
		Name:      id,
		Enabled:   true,
		Metric:    metric,
		MetricKey: key,
		Operator:  operator,
		Threshold: threshold,
		Severity:  "critical",
	}
}

func notifiedNodes(notifier *server.FakeNotifier) []string {
	nodes := []string{}
	for _, payload := range notifier.InputPayloads {
		nodes = append(nodes, payload.Fields["Node"])
	}
	return nodes
}

func TestAlarmstore_EvaluateAlarms_SkipsUnreportedMetric(t *testing.T) {
	defer licensing.Shutdown()
	licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")

	tests := []struct {
		name     string
		alarm    model.Alarm
		nodes    []*model.Node
		reported map[string][]string
		expected []string
	}{
		{
			name:     "pcap retention only on the node that reported it",
			alarm:    testAlarm("pcap", "pcap_retention", "pcap_retention", "lt", "1"),
			nodes:    []*model.Node{{Id: "manager"}, {Id: "sensor", PcapDays: 0.5}},
			reported: map[string][]string{"sensor": {metricKeyPcapRetention}},
			expected: []string{"sensor"},
		},
		{
			name:     "loss with an empty key is skipped on a node that reported only zeek loss",
			alarm:    testAlarm("loss", "loss", "", "lt", "5"),
			nodes:    []*model.Node{{Id: "sensor"}},
			reported: map[string][]string{"sensor": {metricKeyZeekLoss}},
			expected: []string{},
		},
		{
			name:     "an empty key on a node that reported the default is evaluated",
			alarm:    testAlarm("disk-empty", "disk", "", "gt", "90"),
			nodes:    []*model.Node{{Id: "sensor", DiskUsedRootPct: 95}},
			reported: map[string][]string{"sensor": {metricKeyDiskUsedRoot}},
			expected: []string{"sensor"},
		},
		{
			name:     "an unknown key on a node that reported the default is evaluated",
			alarm:    testAlarm("disk-unknown", "disk", "bogus", "gt", "90"),
			nodes:    []*model.Node{{Id: "sensor", DiskUsedRootPct: 95}},
			reported: map[string][]string{"sensor": {metricKeyDiskUsedRoot}},
			expected: []string{"sensor"},
		},
		{
			name:     "an alarm on a removed metric is skipped",
			alarm:    testAlarm("influx", "influxdb_size", "influxdb_size", "gt", "0"),
			nodes:    []*model.Node{{Id: "manager"}},
			reported: map[string][]string{"manager": {"influxdb_size"}},
			expected: []string{},
		},
		{
			name: "a node id alarm on a node that never reported the metric is skipped",
			alarm: func() model.Alarm {
				alarm := testAlarm("node", "pcap_retention", "pcap_retention", "lt", "1")
				alarm.NodeID = "manager"
				return alarm
			}(),
			nodes:    []*model.Node{{Id: "manager"}, {Id: "sensor"}},
			reported: map[string][]string{"sensor": {metricKeyPcapRetention}},
			expected: []string{},
		},
		{
			name:     "raid status only where reported",
			alarm:    testAlarm("raid", "raid_status", "raidStatus", "ne", "ok"),
			nodes:    []*model.Node{{Id: "a", RaidStatus: "unknown"}, {Id: "b", RaidStatus: "fault"}},
			reported: map[string][]string{"b": {metricKeyRaidStatus}},
			expected: []string{"b"},
		},
		{
			name:     "eventstore status only where reported",
			alarm:    testAlarm("es", "eventstore_status", "eventstoreStatus", "ne", "ok"),
			nodes:    []*model.Node{{Id: "a", EventstoreStatus: "unknown"}, {Id: "b", EventstoreStatus: "fault"}},
			reported: map[string][]string{"b": {metricKeyEventstoreStatus}},
			expected: []string{"b"},
		},
		{
			name:     "process status is always evaluated",
			alarm:    testAlarm("proc", "process_status", "processStatus", "eq", "unknown"),
			nodes:    []*model.Node{{Id: "a", ProcessStatus: "unknown"}},
			reported: map[string][]string{},
			expected: []string{"a"},
		},
		{
			name:     "connection status is always evaluated",
			alarm:    testAlarm("conn", "connection_status", "connectionStatus", "eq", "fault"),
			nodes:    []*model.Node{{Id: "a", ConnectionStatus: "fault"}, {Id: "b", ConnectionStatus: "fault"}},
			reported: map[string][]string{},
			expected: []string{"a", "b"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, notifier := newEvalStore(t, []model.Alarm{test.alarm}, test.nodes, reportedMetrics(test.reported), newStateDB())
			require.NoError(t, store.EvaluateAlarms(context.Background()))
			assert.Equal(t, test.expected, notifiedNodes(notifier))
		})
	}
}

func TestAlarmstore_EvaluateAlarms_MonitorTraffic(t *testing.T) {
	defer licensing.Shutdown()
	licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")

	pm := newCachedPostgresMetrics()
	pm.trafficMonInMbs["manager"] = 0
	pm.trafficMonInMbs["sensor"] = 0
	manager := &model.Node{Id: "manager", Role: "so-manager"}
	sensor := &model.Node{Id: "sensor", Role: "so-sensor"}
	pm.UpdateNodeMetrics(context.Background(), manager)
	pm.UpdateNodeMetrics(context.Background(), sensor)

	alarm := testAlarm("mon", "net", "traffic_mon_in", "lt", "5")
	store, notifier := newEvalStore(t, []model.Alarm{alarm}, []*model.Node{manager, sensor}, pm, newStateDB())
	require.NoError(t, store.EvaluateAlarms(context.Background()))
	assert.Equal(t, []string{"sensor"}, notifiedNodes(notifier))
}

func TestAlarmstore_EvaluateAlarms_SkippedNodeKeepsState(t *testing.T) {
	triggered := time.Now().Add(-time.Hour)
	existing := &model.AlarmState{
		AlarmID:     "pcap",
		NodeID:      "manager",
		Status:      model.AlarmStatusActive,
		Threshold:   "1",
		TriggeredAt: &triggered,
	}
	sdb := newStateDB(existing)
	alarm := testAlarm("pcap", "pcap_retention", "pcap_retention", "lt", "2")
	store, _ := newEvalStore(t, []model.Alarm{alarm}, []*model.Node{{Id: "manager", PcapDays: 5}}, reportedMetrics(nil), sdb)

	require.NoError(t, store.EvaluateAlarms(context.Background()))
	state := sdb.get("pcap", "manager")
	require.NotNil(t, state)
	assert.Equal(t, model.AlarmStatusActive, state.Status)
	assert.Equal(t, "1", state.Threshold)
}

func TestAlarmstore_EvaluateAlarms_PcapEndToEnd(t *testing.T) {
	defer licensing.Shutdown()
	licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")

	pm := newCachedPostgresMetrics()
	pm.pcapDays["sensor"] = 0.5
	manager := &model.Node{Id: "manager", Role: "so-manager", PcapDays: 0.5}
	sensor := &model.Node{Id: "sensor", Role: "so-sensor"}
	pm.UpdateNodeMetrics(context.Background(), manager)
	pm.UpdateNodeMetrics(context.Background(), sensor)
	assert.False(t, pm.HasReported("manager", metricKeyPcapRetention))
	assert.True(t, pm.HasReported("sensor", metricKeyPcapRetention))

	sdb := newStateDB()
	alarm := testAlarm("pcap", "pcap_retention", "pcap_retention", "lt", "1")
	store, notifier := newEvalStore(t, []model.Alarm{alarm}, []*model.Node{manager, sensor}, pm, sdb)
	require.NoError(t, store.EvaluateAlarms(context.Background()))

	assert.Equal(t, []string{"sensor"}, notifiedNodes(notifier))
	assert.Nil(t, sdb.get("pcap", "manager"))
	state := sdb.get("pcap", "sensor")
	require.NotNil(t, state)
	assert.Equal(t, model.AlarmStatusActive, state.Status)
	assert.Equal(t, "0.5", state.CurrentValue)
	assert.Equal(t, "pcap_retention", state.MetricKey)
}

func TestAlarmstore_EvaluateAlarms_NetDropsSkipsManager(t *testing.T) {
	defer licensing.Shutdown()
	licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")

	pm := newCachedPostgresMetrics()
	pm.trafficMonInDropsPps["manager"] = 0
	pm.trafficMonInDropsPps["sensor"] = 0
	manager := &model.Node{Id: "manager", Role: "so-manager"}
	sensor := &model.Node{Id: "sensor", Role: "so-sensor"}
	pm.UpdateNodeMetrics(context.Background(), manager)
	pm.UpdateNodeMetrics(context.Background(), sensor)
	assert.False(t, pm.HasReported("manager", metricKeyTrafficMonDrops))
	assert.True(t, pm.HasReported("sensor", metricKeyTrafficMonDrops))

	alarm := testAlarm("drops", "net_drops", "traffic_mon_drops", "lt", "5")
	store, notifier := newEvalStore(t, []model.Alarm{alarm}, []*model.Node{manager, sensor}, pm, newStateDB())
	require.NoError(t, store.EvaluateAlarms(context.Background()))
	assert.Equal(t, []string{"sensor"}, notifiedNodes(notifier))
}

func TestAlarmstore_EvaluateAlarms_RefreshesStateFieldsOnClear(t *testing.T) {
	triggered := time.Now().Add(-time.Hour)
	sdb := newStateDB(&model.AlarmState{
		AlarmID:     "disk",
		NodeID:      "a",
		Status:      model.AlarmStatusActive,
		TriggeredAt: &triggered,
		Metric:      "cpu",
		MetricKey:   "cpu_used",
		Operator:    "lt",
		Threshold:   "10",
	})
	alarm := testAlarm("disk", "disk", "disk_used_nsm", "gt", "95")
	store, _ := newEvalStore(t, []model.Alarm{alarm}, []*model.Node{{Id: "a", DiskUsedNsmPct: 50}}, nil, sdb)

	require.NoError(t, store.EvaluateAlarms(context.Background()))
	state := sdb.get("disk", "a")
	require.NotNil(t, state)
	assert.Equal(t, model.AlarmStatusOk, state.Status)
	require.NotNil(t, state.ClearedAt)
	assert.Equal(t, "disk", state.Metric)
	assert.Equal(t, "disk_used_nsm", state.MetricKey)
	assert.Equal(t, "gt", state.Operator)
	assert.Equal(t, "95", state.Threshold)
	assert.Equal(t, "50", state.CurrentValue)
}

func TestAlarmstore_EvaluateAlarms_NonPostgresMetrics(t *testing.T) {
	defer licensing.Shutdown()
	licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")

	alarm := testAlarm("pcap", "pcap_retention", "pcap_retention", "lt", "1")
	for _, metrics := range []server.Metrics{nil, server.NewFakeMetrics()} {
		store, notifier := newEvalStore(t, []model.Alarm{alarm}, []*model.Node{{Id: "a"}, {Id: "b"}}, metrics, newStateDB())
		require.NoError(t, store.EvaluateAlarms(context.Background()))
		assert.Equal(t, []string{"a", "b"}, notifiedNodes(notifier))
	}
}

func TestAlarmstore_EvaluateAlarms_RefreshesStateFields(t *testing.T) {
	first := time.Now().Add(-time.Minute)
	sdb := newStateDB(&model.AlarmState{
		AlarmID:         "disk",
		NodeID:          "a",
		Status:          model.AlarmStatusOk,
		FirstBreachedAt: &first,
		Metric:          "cpu",
		MetricKey:       "cpu_used",
		Operator:        "lt",
		Threshold:       "10",
	})
	alarm := testAlarm("disk", "disk", "disk_used_nsm", "gt", "95")
	alarm.DurationSeconds = 3600
	store, _ := newEvalStore(t, []model.Alarm{alarm}, []*model.Node{{Id: "a", DiskUsedNsmPct: 97}}, nil, sdb)

	require.NoError(t, store.EvaluateAlarms(context.Background()))
	state := sdb.get("disk", "a")
	require.NotNil(t, state)
	assert.Equal(t, "disk", state.Metric)
	assert.Equal(t, "disk_used_nsm", state.MetricKey)
	assert.Equal(t, "gt", state.Operator)
	assert.Equal(t, "95", state.Threshold)
}

func newBroadcastHost(t *testing.T) (*web.Host, chan string) {
	messages := make(chan string, 10)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, req, nil)
		if err != nil {
			return
		}
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			messages <- string(msg)
		}
	}))
	t.Cleanup(httpSrv.Close)
	wsUrl, _ := url.Parse(httpSrv.URL)
	wsUrl.Scheme = "ws"
	ws, _, err := websocket.DefaultDialer.Dial(wsUrl.String(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { ws.Close() })

	host := web.NewHost("", "", 0, "", nil)
	host.Authorizer = &rbac.FakeAuthorizer{Authorized: true}
	host.AddConnection("user", ws, "127.0.0.1")
	return host, messages
}

func nextMessage(t *testing.T, messages chan string) string {
	select {
	case msg := <-messages:
		return msg
	case <-time.After(5 * time.Second):
		t.Fatal("no broadcast received")
	}
	return ""
}

func requireNoMessage(t *testing.T, messages chan string) {
	t.Helper()
	select {
	case msg := <-messages:
		t.Fatalf("unexpected broadcast: %s", msg)
	case <-time.After(250 * time.Millisecond):
	}
}

func TestAlarmstore_UpdateAlarm_ResetsStates(t *testing.T) {
	defer licensing.Shutdown()
	licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")

	triggered := time.Now().Add(-time.Hour)
	sdb := newStateDB(&model.AlarmState{AlarmID: "cpu", NodeID: "a", Status: model.AlarmStatusActive, Threshold: "80", TriggeredAt: &triggered})
	alarm := testAlarm("cpu", "cpu", "", "gt", "80")
	store, notifier := newEvalStore(t, []model.Alarm{alarm}, []*model.Node{{Id: "a", CpuUsedPct: 95}}, nil, sdb)
	host, messages := newBroadcastHost(t)
	store.server.Host = host

	updated := testAlarm("cpu", "cpu", "", "gt", "90")
	_, err := store.UpdateAlarm(context.Background(), "cpu", &updated)
	require.NoError(t, err)
	assert.Nil(t, sdb.get("cpu", "a"))
	msg := nextMessage(t, messages)
	assert.Contains(t, msg, `"Kind":"alarm:states-reset"`)
	assert.Contains(t, msg, `"alarmId":"cpu"`)
	requireNoMessage(t, messages)

	require.NoError(t, store.EvaluateAlarms(context.Background()))
	state := sdb.get("cpu", "a")
	require.NotNil(t, state)
	assert.Equal(t, model.AlarmStatusActive, state.Status)
	assert.Equal(t, "90", state.Threshold)
	assert.Len(t, notifier.InputPayloads, 1)
	nextMessage(t, messages)

	disabled := testAlarm("cpu", "cpu", "", "gt", "90")
	disabled.Enabled = false
	_, err = store.UpdateAlarm(context.Background(), "cpu", &disabled)
	require.NoError(t, err)
	assert.Nil(t, sdb.get("cpu", "a"))
	assert.Contains(t, nextMessage(t, messages), `"Kind":"alarm:delete"`)
	requireNoMessage(t, messages)
}

func TestAlarmstore_UpdateAlarm_StateDeleteError(t *testing.T) {
	sdb := newStateDB(&model.AlarmState{AlarmID: "cpu", NodeID: "a", Status: model.AlarmStatusActive})
	sdb.deleteErr = errors.New("delete failed")
	store, _ := newEvalStore(t, []model.Alarm{testAlarm("cpu", "cpu", "", "gt", "80")}, nil, nil, sdb)

	updated := testAlarm("cpu", "cpu", "", "gt", "90")
	res, err := store.UpdateAlarm(context.Background(), "cpu", &updated)
	require.NoError(t, err)
	assert.Equal(t, "90", res.Threshold)
	assert.NotNil(t, sdb.get("cpu", "a"))
}

func TestAlarmstore_UpdateAlarm_FailureKeepsStates(t *testing.T) {
	sdb := newStateDB(&model.AlarmState{AlarmID: "cpu", NodeID: "a", Status: model.AlarmStatusActive})
	store, _ := newEvalStore(t, []model.Alarm{testAlarm("cpu", "cpu", "", "gt", "80")}, nil, nil, sdb)

	invalid := testAlarm("cpu", "cpu", "", "gt", "not-a-number")
	_, err := store.UpdateAlarm(context.Background(), "cpu", &invalid)
	assert.Error(t, err)
	assert.NotNil(t, sdb.get("cpu", "a"))

	missing := testAlarm("cpu", "cpu", "", "gt", "90")
	_, err = store.UpdateAlarm(context.Background(), "missing", &missing)
	assert.ErrorIs(t, err, ErrAlarmNotFound)
	assert.NotNil(t, sdb.get("cpu", "a"))

	store.server.Configstore = &failingConfigstore{Configstore: store.server.Configstore}
	_, err = store.UpdateAlarm(context.Background(), "cpu", &missing)
	assert.Error(t, err)
	assert.NotNil(t, sdb.get("cpu", "a"))
}

type failingConfigstore struct {
	server.Configstore
}

func (f *failingConfigstore) UpdateSetting(ctx context.Context, setting *model.Setting, remove bool) error {
	return errors.New("save failed")
}

func TestAlarmstore_UpdateAlarm_WaitsForEvaluation(t *testing.T) {
	sdb := newStateDB()
	blocked := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	sdb.onGet = func() {
		once.Do(func() {
			close(blocked)
			<-release
		})
	}
	store, _ := newEvalStore(t, []model.Alarm{testAlarm("cpu", "cpu", "", "gt", "80")}, []*model.Node{{Id: "a", CpuUsedPct: 95}}, nil, sdb)

	evalDone := make(chan error)
	go func() { evalDone <- store.EvaluateAlarms(context.Background()) }()
	<-blocked

	updateDone := make(chan error)
	go func() {
		updated := testAlarm("cpu", "cpu", "", "gt", "99")
		_, err := store.UpdateAlarm(context.Background(), "cpu", &updated)
		updateDone <- err
	}()

	select {
	case <-updateDone:
		t.Fatal("update finished while an evaluation was in progress")
	case <-time.After(100 * time.Millisecond):
	}

	createDone := make(chan error)
	go func() {
		created := testAlarm("disk", "disk", "", "gt", "90")
		_, err := store.CreateAlarm(context.Background(), &created)
		createDone <- err
	}()
	select {
	case err := <-createDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("create waited on an evaluation in progress")
	}

	close(release)
	require.NoError(t, <-evalDone)
	require.NoError(t, <-updateDone)
	assert.Nil(t, sdb.get("cpu", "a"))

	alarms, err := store.GetAlarms(context.Background())
	require.NoError(t, err)
	require.Len(t, alarms, 2)
	assert.Equal(t, "99", alarms[0].Threshold)
	assert.Equal(t, "disk", alarms[1].ID)
}
