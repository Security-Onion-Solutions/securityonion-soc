// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/config"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/module"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/web"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// listAlarmsStore fails GetAlarmStates on its own when statesErr is set.
type listAlarmsStore struct {
	*server.FakeAlarmstore
	statesErr error
}

func (s *listAlarmsStore) GetAlarmStates(ctx context.Context) ([]model.AlarmState, error) {
	if s.statesErr != nil {
		return nil, s.statesErr
	}
	return s.FakeAlarmstore.GetAlarmStates(ctx)
}

type listAlarmsDatastore struct {
	*server.FakeDatastore
	nodes []*model.Node
}

func (d *listAlarmsDatastore) GetNodes(ctx context.Context) []*model.Node {
	return d.nodes
}

func newListAlarmsServer(store server.Alarmstore, nodes ...*model.Node) *server.Server {
	return &server.Server{
		Config:     &config.ServerConfig{},
		Alarmstore: store,
		Datastore:  &listAlarmsDatastore{FakeDatastore: server.NewFakeDatastore(), nodes: nodes},
	}
}

func listAlarmsContext() context.Context {
	return context.WithValue(context.Background(), web.ContextKeyRequestorId, "test-user-id")
}

func runListAlarms(t *testing.T, tool *ListAlarmsTool, srv *server.Server, params string) *listAlarmsResult {
	result, err := tool.Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: json.RawMessage(params)})
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "list_alarms", result.ToolName)
	assert.Equal(t, "test-user-id", result.OnBehalfOfUser)

	res, ok := result.Result.(*listAlarmsResult)
	require.True(t, ok)
	return res
}

func alarmState(alarmId, nodeId, status string) model.AlarmState {
	return model.AlarmState{AlarmID: alarmId, NodeID: nodeId, Status: status}
}

func stateKeys(states []listedAlarmState) []string {
	keys := make([]string, 0, len(states))
	for _, state := range states {
		keys = append(keys, state.AlarmID+"@"+state.NodeID)
	}
	return keys
}

func TestListAlarmsTool_GetName(t *testing.T) {
	assert.Equal(t, "list_alarms", (&ListAlarmsTool{}).GetName())
	assert.Contains(t, knownTools, "list_alarms")
}

func TestListAlarmsTool_GetSchema(t *testing.T) {
	schema := (&ListAlarmsTool{}).GetSchema()

	require.NotNil(t, schema.Json)
	assert.Len(t, schema.Json.Properties, 2)
	assert.Equal(t, "string", schema.Json.Properties["nodeId"].Type)
	assert.Equal(t, "boolean", schema.Json.Properties["includeOk"].Type)
	assert.Empty(t, schema.Json.Required)
}

func TestNewListAlarmsTool_Settings(t *testing.T) {
	testCases := []struct {
		name     string
		cfg      map[string]any
		expected int
	}{
		{"nil", nil, 50},
		{"set", map[string]any{"maxStates": float64(10)}, 10},
		{"zero uses the default", map[string]any{"maxStates": float64(0)}, 50},
		{"negative uses the default", map[string]any{"maxStates": float64(-3)}, 50},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tool := newListAlarmsTool(tc.cfg)
			assert.Equal(t, tc.expected, tool.getMaxStates())
			assert.Contains(t, tool.GetDescription(), fmt.Sprintf("At most %d states", tc.expected))
		})
	}

	assert.Equal(t, 50, (&ListAlarmsTool{}).getMaxStates())
}

func TestAssistantCoordinator_InitListAlarmsSettings(t *testing.T) {
	stubEmbeddedSystemPrompt(t)
	ac, _ := newAgenticTestCoordinator()

	require.NoError(t, ac.Init(module.ModuleConfig{
		"tools": map[string]any{"listAlarms": map[string]any{"maxStates": float64(7)}},
	}))

	tool, ok := ac.FunctionLibrary["list_alarms"].(*ListAlarmsTool)
	require.True(t, ok)
	assert.Equal(t, 7, tool.getMaxStates())
	assert.Contains(t, tool.GetDescription(), "At most 7 states")
	// The shared registry keeps its unconfigured instance.
	assert.Zero(t, knownTools["list_alarms"].(*ListAlarmsTool).maxStates)
}

func TestListAlarmsTool_Execute_Failures(t *testing.T) {
	unauthorized := model.NewUnauthorized("test-user-id", "read", "nodes")

	testCases := []struct {
		name          string
		params        string
		nilStore      bool
		alarmsErr     error
		statesErr     error
		expectedError string
	}{
		{name: "no alarm store", params: `{}`, nilStore: true, expectedError: "ERROR_ALARM_NOT_ENABLED"},
		{name: "alarm read refused", params: `{}`, alarmsErr: unauthorized, expectedError: "ERROR_PERMISSION_DENIED"},
		{name: "state read refused", params: `{}`, statesErr: unauthorized, expectedError: "ERROR_PERMISSION_DENIED"},
		{name: "alarm read fails", params: `{}`, alarmsErr: errors.New("config store unavailable"), expectedError: "ERROR_ALARM_QUERY_FAILED"},
		{name: "state read fails alone", params: `{}`, statesErr: errors.New("connection refused"), expectedError: "ERROR_ALARM_QUERY_FAILED"},
		{name: "unknown argument", params: `{"node": "sensor-01"}`, expectedError: "ERROR_ASSISTANT_UNMARSHAL_PARAMS"},
		{name: "wrong type", params: `{"includeOk": "yes"}`, expectedError: "ERROR_ASSISTANT_UNMARSHAL_PARAMS"},
		{name: "malformed", params: `{bad`, expectedError: "ERROR_ASSISTANT_UNMARSHAL_PARAMS"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var store server.Alarmstore
			if !tc.nilStore {
				fake := server.NewFakeAlarmstore()
				fake.Err = tc.alarmsErr
				store = &listAlarmsStore{FakeAlarmstore: fake, statesErr: tc.statesErr}
			}

			result, err := (&ListAlarmsTool{}).Execute(listAlarmsContext(), newListAlarmsServer(store), &model.ToolRequest{Params: json.RawMessage(tc.params)})

			assert.EqualError(t, err, tc.expectedError)
			assert.Nil(t, result)
		})
	}
}

func TestListAlarmsTool_Execute_Filters(t *testing.T) {
	fake := server.NewFakeAlarmstore()
	fake.Alarms = []model.Alarm{{ID: "cpu", Severity: "high"}}
	fake.States = []model.AlarmState{
		alarmState("cpu", "sensor-01", model.AlarmStatusActive),
		alarmState("cpu", "sensor-02", model.AlarmStatusActive),
		alarmState("cpu", "search-01", model.AlarmStatusOk),
	}
	nodes := []*model.Node{{Id: "sensor-01"}, {Id: "sensor-02"}, {Id: "search-01"}}
	srv := newListAlarmsServer(&listAlarmsStore{FakeAlarmstore: fake}, nodes...)

	testCases := []struct {
		name     string
		params   string
		expected []string
		unknown  bool
	}{
		{"no params", ``, []string{"cpu@sensor-01", "cpu@sensor-02"}, false},
		{"default keeps active", `{}`, []string{"cpu@sensor-01", "cpu@sensor-02"}, false},
		{"includeOk keeps all", `{"includeOk": true}`, []string{"cpu@sensor-01", "cpu@sensor-02", "cpu@search-01"}, false},
		{"nodeId filters", `{"nodeId": "sensor-02"}`, []string{"cpu@sensor-02"}, false},
		{"ALL is every node", `{"nodeId": "ALL"}`, []string{"cpu@sensor-01", "cpu@sensor-02"}, false},
		{"trimmed and any case", `{"nodeId": " Sensor-01 "}`, []string{"cpu@sensor-01"}, false},
		{"ok node without includeOk", `{"nodeId": "search-01"}`, []string{}, false},
		{"unknown node", `{"nodeId": "sensor-99"}`, []string{}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			res := runListAlarms(t, &ListAlarmsTool{}, srv, tc.params)
			assert.Equal(t, tc.expected, stateKeys(res.States))
			assert.Equal(t, len(tc.expected), res.MatchedStates)
			assert.False(t, res.StatesCut)
			assert.Equal(t, tc.unknown, res.UnknownNodeId)
			assert.Equal(t, fake.Alarms, res.Alarms)
		})
	}
}

func TestListAlarmsTool_Execute_UnknownNodeWithoutNodes(t *testing.T) {
	fake := server.NewFakeAlarmstore()
	res := runListAlarms(t, &ListAlarmsTool{}, newListAlarmsServer(&listAlarmsStore{FakeAlarmstore: fake}), `{"nodeId": "sensor-99"}`)
	assert.False(t, res.UnknownNodeId)
}

func TestListAlarmsTool_Execute_SortAndCut(t *testing.T) {
	older := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)

	critical := alarmState("disk", "sensor-01", model.AlarmStatusActive)
	critical.TriggeredAt = &older
	critical.UpdatedAt = older
	highNew := alarmState("cpu", "sensor-01", model.AlarmStatusActive)
	highNew.TriggeredAt = &newer
	highNew.UpdatedAt = newer.Add(time.Hour)
	highOld := alarmState("cpu", "sensor-02", model.AlarmStatusActive)
	highOld.TriggeredAt = &older
	highNilB := alarmState("cpu", "sensor-04", model.AlarmStatusActive)
	highNilA := alarmState("cpu", "sensor-03", model.AlarmStatusActive)
	tieB := alarmState("mem", "sensor-05", model.AlarmStatusActive)
	tieA := alarmState("load", "sensor-05", model.AlarmStatusActive)
	unknownSeverity := alarmState("odd", "sensor-01", model.AlarmStatusActive)
	missingAlarm := alarmState("deleted", "sensor-01", model.AlarmStatusActive)
	okCritical := alarmState("disk", "sensor-02", model.AlarmStatusOk)

	fake := server.NewFakeAlarmstore()
	fake.Alarms = []model.Alarm{
		{ID: "disk", Severity: " Critical "},
		{ID: "cpu", Severity: "high"},
		{ID: "mem", Severity: "info"},
		{ID: "load", Severity: "info"},
		{ID: "odd", Severity: "urgent"},
	}
	fake.States = []model.AlarmState{okCritical, missingAlarm, unknownSeverity, tieB, tieA, highNilB, highNilA, highOld, highNew, critical}
	srv := newListAlarmsServer(&listAlarmsStore{FakeAlarmstore: fake})

	res := runListAlarms(t, &ListAlarmsTool{}, srv, `{"includeOk": true}`)
	assert.Equal(t, []string{
		"disk@sensor-01",
		"cpu@sensor-01",
		"cpu@sensor-02",
		"cpu@sensor-03",
		"cpu@sensor-04",
		"load@sensor-05",
		"mem@sensor-05",
		"deleted@sensor-01",
		"odd@sensor-01",
		"disk@sensor-02",
	}, stateKeys(res.States))
	assert.Equal(t, 10, res.MatchedStates)
	assert.False(t, res.StatesCut)

	// The critical state has the oldest updatedAt and still survives the cut.
	h := memory.New()
	ctx := log.NewContext(listAlarmsContext(), &log.Logger{Handler: h, Level: log.DebugLevel})
	result, err := newListAlarmsTool(map[string]any{"maxStates": float64(2)}).Execute(ctx, srv, &model.ToolRequest{Params: json.RawMessage(`{}`)})
	require.NoError(t, err)
	res = result.Result.(*listAlarmsResult)
	assert.Equal(t, []string{"disk@sensor-01", "cpu@sensor-01"}, stateKeys(res.States))
	assert.Equal(t, 9, res.MatchedStates)
	assert.True(t, res.StatesCut)

	require.Len(t, h.Entries, 1)
	assert.Equal(t, log.WarnLevel, h.Entries[0].Level)
	assert.Equal(t, 9, h.Entries[0].Fields.Get("listAlarmsMatchedStates"))
	assert.Equal(t, 2, h.Entries[0].Fields.Get("listAlarmsMaxStates"))
}

func TestListAlarmsTool_Execute_NodeOfflineAndValue(t *testing.T) {
	fake := server.NewFakeAlarmstore()
	fake.Alarms = []model.Alarm{{ID: "cpu", Severity: "high"}}
	healthy := alarmState("cpu", "sensor-01", model.AlarmStatusActive)
	healthy.CurrentValue = strings.Repeat("v", 300)
	faulted := alarmState("cpu", "Sensor-02", model.AlarmStatusActive)
	missing := alarmState("cpu", "sensor-03", model.AlarmStatusActive)
	cleared := alarmState("cpu", "sensor-01b", model.AlarmStatusOk)
	fake.States = []model.AlarmState{healthy, faulted, missing, cleared}
	store := &listAlarmsStore{FakeAlarmstore: fake}

	nodes := []*model.Node{
		{Id: "sensor-01", ConnectionStatus: model.NodeStatusOk},
		{Id: "sensor-02", ConnectionStatus: model.NodeStatusFault},
		{Id: "sensor-01b", ConnectionStatus: model.NodeStatusOk},
	}

	res := runListAlarms(t, &ListAlarmsTool{}, newListAlarmsServer(store, nodes...), `{"includeOk": true}`)
	offline := map[string]bool{}
	for _, state := range res.States {
		offline[state.NodeID] = state.NodeOffline
		if state.NodeID == "sensor-01" {
			assert.Equal(t, strings.Repeat("v", 200)+"…", state.CurrentValue)
		}
	}
	assert.Equal(t, map[string]bool{"sensor-01": false, "Sensor-02": true, "sensor-03": true, "sensor-01b": false}, offline)

	// Without nodes/read nothing is marked offline.
	res = runListAlarms(t, &ListAlarmsTool{}, newListAlarmsServer(store), `{"includeOk": true}`)
	for _, state := range res.States {
		assert.False(t, state.NodeOffline, state.NodeID)
	}
}

func TestListAlarmsTool_Execute_EmptyEncodesArrays(t *testing.T) {
	fake := server.NewFakeAlarmstore()
	fake.Alarms = nil
	fake.States = []model.AlarmState{alarmState("cpu", "sensor-01", model.AlarmStatusOk)}

	res := runListAlarms(t, &ListAlarmsTool{}, newListAlarmsServer(&listAlarmsStore{FakeAlarmstore: fake}), `{}`)

	raw, err := json.Marshal(res)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"alarms":[]`)
	assert.Contains(t, string(raw), `"states":[]`)
	assert.Contains(t, string(raw), `"matchedStates":0`)
}
