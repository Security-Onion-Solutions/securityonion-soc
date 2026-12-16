// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func storedNsmAlarm() model.Alarm {
	return model.Alarm{
		ID:              "a1",
		Name:            "NSM Disk",
		Enabled:         true,
		Metric:          "disk",
		MetricKey:       "disk_used_nsm",
		Operator:        "gt",
		Threshold:       "90",
		DurationSeconds: 120,
		Severity:        "high",
		ClearedSeverity: "info",
		Destinations:    []string{"soc-bell"},
		Recipients:      []string{"user-1"},
		Note:            "watch",
	}
}

var updateAlarmBase = map[string]any{
	"id":            "a1",
	"currentName":   "NSM Disk",
	"currentNodeId": "",
}

func runUpdateAlarm(t *testing.T, srv *server.Server, params string) *alarmWriteResult {
	t.Helper()
	resp, err := (&UpdateAlarmTool{}).Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: json.RawMessage(params)})
	return alarmWriteResultOf(t, resp, err)
}

func TestUpdateAlarmTool_Registration(t *testing.T) {
	assert.Equal(t, "update_alarm", (&UpdateAlarmTool{}).GetName())
	assert.Contains(t, knownTools, "update_alarm")
}

func TestUpdateAlarmTool_Schema(t *testing.T) {
	schema := (&UpdateAlarmTool{}).GetSchema().Json
	require.NotNil(t, schema)
	assert.Equal(t, []string{"id", "currentName", "currentNodeId"}, schema.Required)

	names := []string{}
	for name := range schema.Properties {
		names = append(names, name)
	}
	assert.ElementsMatch(t, append([]string{"id", "currentName", "currentNodeId", approvalMessageParam}, alarmUpdateKeys...), names)
	assert.Nil(t, schema.Properties["enabled"].Default)
}

func TestUpdateAlarmTool_Gates(t *testing.T) {
	srv, store := newAlarmWriteServer(storedNsmAlarm())
	srv.Authorizer = permissionAuthorizer{"config/read": true}
	_, err := (&UpdateAlarmTool{}).Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: json.RawMessage(alarmParams(updateAlarmBase, map[string]any{"enabled": false}))})
	assert.EqualError(t, err, "ERROR_PERMISSION_DENIED")
	assert.Zero(t, store.updates)

	srv.Alarmstore = nil
	_, err = (&UpdateAlarmTool{}).Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: json.RawMessage(alarmParams(updateAlarmBase, map[string]any{"enabled": false}))})
	assert.EqualError(t, err, "ERROR_ALARM_NOT_ENABLED")
}

func TestUpdateAlarmTool_OnlyGivenFieldsChange(t *testing.T) {
	srv, store := newAlarmWriteServer(storedNsmAlarm())
	ctx, logs := capturedLogger()
	ctx = context.WithValue(ctx, web.ContextKeyRequestorId, "test-user-id")
	params := alarmParams(updateAlarmBase, map[string]any{"threshold": "95", "note": nil, "approvalMessage": "Raise NSM Disk from 90 to 95"})

	resp, err := (&UpdateAlarmTool{}).Execute(ctx, srv, &model.ToolRequest{Params: json.RawMessage(params)})
	result := alarmWriteResultOf(t, resp, err)

	require.True(t, result.Saved)
	assert.True(t, result.Changed)
	expected := storedNsmAlarm()
	expected.Threshold = "95"
	assert.Equal(t, expected, *result.Alarm)
	assert.Equal(t, []model.Alarm{expected}, store.Alarms)

	require.Len(t, logs.Entries, 1)
	assert.Equal(t, "Alarm updated by Onion AI", logs.Entries[0].Message)
	assert.Equal(t, "a1", logs.Entries[0].Fields.Get("alarmId"))
	assert.Equal(t, []string{"threshold"}, logs.Entries[0].Fields.Get("alarmChangedFields"))
}

func TestUpdateAlarmTool_NullKeepsStored(t *testing.T) {
	srv, store := newAlarmWriteServer(storedNsmAlarm())
	result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"threshold": json.RawMessage("null"), "destinations": json.RawMessage("null"), "severity": "low"}))

	require.True(t, result.Saved)
	assert.Equal(t, "90", store.Alarms[0].Threshold)
	assert.Equal(t, []string{"soc-bell"}, store.Alarms[0].Destinations)
	assert.Equal(t, "low", store.Alarms[0].Severity)
}

func TestUpdateAlarmTool_TurnOff(t *testing.T) {
	stored := storedNsmAlarm()
	// A destination since deleted, and another alarm with the same name.
	stored.Destinations = []string{"soc-bell", "gone"}
	srv, store := newAlarmWriteServer(stored, model.Alarm{ID: "a2", Name: "NSM Disk", NodeID: "sensor-01"})

	result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"enabled": false, "destinations": []string{"soc-bell", "gone"}}))

	require.True(t, result.Saved, result.Problem)
	assert.False(t, store.Alarms[0].Enabled)
	assert.Equal(t, []string{"soc-bell", "gone"}, store.Alarms[0].Destinations)
}

func TestUpdateAlarmTool_AllEcho(t *testing.T) {
	srv, store := newAlarmWriteServer(storedNsmAlarm())
	result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"enabled": true, "threshold": "90", "severity": "high", "destinations": []string{"soc-bell"}}))

	assert.True(t, result.Saved)
	assert.False(t, result.Changed)
	assert.Equal(t, storedNsmAlarm(), *result.Alarm)
	assert.Zero(t, store.updates)
}

func TestUpdateAlarmTool_EchoAsSaved(t *testing.T) {
	boolAlarm := model.Alarm{ID: "a1", Name: "NSM Disk", Enabled: true, Metric: "os_needs_restart", Operator: "eq", Threshold: "true", Severity: "high", ClearedSeverity: "info"}
	twoDestinations := storedNsmAlarm()
	twoDestinations.Destinations = []string{"soc-bell", "email"}
	noCleared := storedNsmAlarm()
	noCleared.ClearedSeverity = ""
	tests := []struct {
		name      string
		stored    model.Alarm
		overrides map[string]any
	}{
		{"severity spelling", storedNsmAlarm(), map[string]any{"severity": "High ", "clearedSeverity": "INFO"}},
		{"boolean threshold of 1", boolAlarm, map[string]any{"threshold": "1"}},
		{"reordered destinations", twoDestinations, map[string]any{"destinations": []string{"email", "soc-bell"}}},
		{"none over empty cleared severity", noCleared, map[string]any{"clearedSeverity": "none"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv, store := newAlarmWriteServer(test.stored)
			result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, test.overrides))
			assert.True(t, result.Saved)
			assert.False(t, result.Changed)
			assert.Zero(t, store.updates)
		})
	}
}

func TestUpdateAlarmTool_EchoKeepsStoredSpelling(t *testing.T) {
	stored := storedNsmAlarm()
	// A destination since deleted.
	stored.Destinations = []string{"soc-bell", "gone"}
	srv, store := newAlarmWriteServer(stored)

	result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"enabled": false, "severity": "HIGH", "destinations": []string{"gone", "soc-bell"}}))

	require.True(t, result.Saved, result.Problem)
	assert.True(t, result.Changed)
	expected := stored
	expected.Enabled = false
	assert.Equal(t, expected, store.Alarms[0])
}

func TestUpdateAlarmTool_RepeatedDestinations(t *testing.T) {
	srv, store := newAlarmWriteServer(storedNsmAlarm())
	result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"destinations": []string{"email", "soc-bell", "email"}}))

	require.True(t, result.Saved, result.Problem)
	assert.True(t, result.Changed)
	assert.Equal(t, []string{"email", "soc-bell"}, store.Alarms[0].Destinations)
}

func TestUpdateAlarmTool_DestinationsSameLength(t *testing.T) {
	srv, store := newAlarmWriteServer(storedNsmAlarm())
	result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"destinations": []string{"email"}}))

	require.True(t, result.Saved)
	assert.True(t, result.Changed)
	assert.Equal(t, []string{"email"}, store.Alarms[0].Destinations)
}

func TestUpdateAlarmTool_Target(t *testing.T) {
	stored := storedNsmAlarm()
	stored.Name = "  NSM   Disk "

	for _, currentNodeId := range []string{"", "all", "ALL", " All "} {
		srv, _ := newAlarmWriteServer(stored)
		result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"currentName": "nsm disk", "currentNodeId": currentNodeId, "enabled": false}))
		assert.True(t, result.Saved, currentNodeId)
	}

	stored.NodeID = "sensor-01"
	srv, _ := newAlarmWriteServer(stored)
	result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"currentName": "NSM Disk", "currentNodeId": "Sensor-01 ", "enabled": false}))
	assert.True(t, result.Saved)
}

func TestUpdateAlarmTool_NotFound(t *testing.T) {
	tests := []struct {
		name      string
		overrides map[string]any
		field     string
	}{
		{"unknown ID", map[string]any{"id": "a9", "enabled": false}, "id"},
		{"other name", map[string]any{"currentName": "Root Disk", "enabled": false}, "currentName"},
		{"other node", map[string]any{"currentNodeId": "sensor-01", "enabled": false}, "currentNodeId"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv, store := newAlarmWriteServer(storedNsmAlarm())
			result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, test.overrides))
			assertAlarmRefused(t, result, toolProblemNotFound, test.field)
			assert.Zero(t, store.updates)
		})
	}

	srv, store := newAlarmWriteServer(storedNsmAlarm())
	store.getErr = server.ErrInvalidAlarmID
	result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"id": "a 1", "enabled": false}))
	assertAlarmRefused(t, result, toolProblemNotFound, "id")
}

func TestUpdateAlarmTool_Refusals(t *testing.T) {
	tests := []struct {
		name      string
		overrides map[string]any
		field     string
	}{
		{"name", map[string]any{"name": "Root Disk"}, "name"},
		{"metric", map[string]any{"metric": "cpu"}, "metric"},
		{"nodeId", map[string]any{"nodeId": "sensor-01"}, "nodeId"},
		{"operator", map[string]any{"operator": "lt"}, "operator"},
		{"recipients", map[string]any{"recipients": []string{}}, "recipients"},
		{"folded key", map[string]any{"threſhold": "95"}, "threſhold"},
		{"missing currentNodeId", map[string]any{"currentNodeId": nil, "enabled": false}, "currentNodeId"},
		{"null currentNodeId", map[string]any{"currentNodeId": json.RawMessage("null"), "enabled": false}, "currentNodeId"},
		{"number currentName", map[string]any{"currentName": 1, "enabled": false}, "currentName"},
		{"invisible currentName", map[string]any{"currentName": "NSM​Disk", "enabled": false}, "currentName"},
		{"empty id", map[string]any{"id": "", "enabled": false}, ""},
		{"number threshold", map[string]any{"threshold": 95}, "threshold"},
		{"NaN threshold", map[string]any{"threshold": "NaN"}, "threshold"},
		{"unknown severity", map[string]any{"severity": "urgent"}, "severity"},
		{"unknown destination", map[string]any{"destinations": []string{"pager"}}, "destinations"},
		{"invisible note", map[string]any{"note": "watch​this"}, "note"},
		{"note over the byte limit", map[string]any{"note": strings.Repeat("é", model.MAX_ALARM_NOTE_LEN/2+1)}, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv, store := newAlarmWriteServer(storedNsmAlarm())
			result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, test.overrides))
			assertAlarmRefused(t, result, toolProblemParameterInvalid, test.field)
			assert.Zero(t, store.updates)
			assert.Equal(t, storedNsmAlarm(), store.Alarms[0])
		})
	}
}

func TestUpdateAlarmTool_StoredBooleanOperator(t *testing.T) {
	stored := model.Alarm{ID: "a1", Name: "NSM Disk", Enabled: true, Metric: "os_needs_restart", Operator: "gt", Threshold: "true", Severity: "high"}
	srv, store := newAlarmWriteServer(stored)

	result := runUpdateAlarm(t, srv, alarmParams(updateAlarmBase, map[string]any{"threshold": "false"}))

	assertAlarmRefused(t, result, toolProblemParameterInvalid, "")
	assert.Equal(t, "alarm operator must be equals or not equals for a boolean metric", result.Problem.Reason)
	assert.Zero(t, store.updates)
}

func TestUpdateAlarmTool_StoreFailures(t *testing.T) {
	params := json.RawMessage(alarmParams(updateAlarmBase, map[string]any{"enabled": false}))

	srv, store := newAlarmWriteServer(storedNsmAlarm())
	store.getErr = errors.New("db down")
	_, err := (&UpdateAlarmTool{}).Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: params})
	assert.EqualError(t, err, "ERROR_ALARM_SAVE_FAILED")

	srv, store = newAlarmWriteServer(storedNsmAlarm())
	store.updateErr = errors.New("write failed")
	_, err = (&UpdateAlarmTool{}).Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: params})
	assert.EqualError(t, err, "ERROR_ALARM_SAVE_FAILED")

	// Deleted between the read and the write.
	srv, store = newAlarmWriteServer(storedNsmAlarm())
	store.updateErr = server.ErrAlarmNotFound
	result := runUpdateAlarm(t, srv, string(params))
	assertAlarmRefused(t, result, toolProblemNotFound, "id")
}
