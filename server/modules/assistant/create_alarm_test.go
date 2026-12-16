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

	"github.com/apex/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var createAlarmBase = map[string]any{
	"name":      "High CPU",
	"metric":    "cpu",
	"operator":  "gt",
	"threshold": "90",
	"severity":  "high",
}

func runCreateAlarm(t *testing.T, srv *server.Server, params string) *alarmWriteResult {
	t.Helper()
	resp, err := (&CreateAlarmTool{}).Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: json.RawMessage(params)})
	return alarmWriteResultOf(t, resp, err)
}

func TestCreateAlarmTool_Registration(t *testing.T) {
	assert.Equal(t, "create_alarm", (&CreateAlarmTool{}).GetName())
	assert.Contains(t, knownTools, "create_alarm")
}

func TestCreateAlarmTool_Schema(t *testing.T) {
	schema := (&CreateAlarmTool{}).GetSchema().Json
	require.NotNil(t, schema)
	assert.Equal(t, []string{"name", "metric", "operator", "threshold", "severity"}, schema.Required)

	names := []string{}
	for name := range schema.Properties {
		names = append(names, name)
	}
	// The store assigns id; the model can't know recipients.
	assert.ElementsMatch(t, append(names, "id", "recipients"), append(jsonNames(model.Alarm{}), approvalMessageParam))
	assert.NotEmpty(t, schema.Properties["destinations"].Items)
	assert.Contains(t, schema.Properties["metric"].Description, "cpu (keys cpu_used; numeric, percent)")
}

func TestCreateAlarmTool_Gates(t *testing.T) {
	srv, store := newAlarmWriteServer()
	srv.Authorizer = permissionAuthorizer{"config/read": true}
	_, err := (&CreateAlarmTool{}).Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: json.RawMessage(alarmParams(createAlarmBase, nil))})
	assert.EqualError(t, err, "ERROR_PERMISSION_DENIED")
	assert.Empty(t, store.Alarms)

	srv.Alarmstore = nil
	_, err = (&CreateAlarmTool{}).Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: json.RawMessage(alarmParams(createAlarmBase, nil))})
	assert.EqualError(t, err, "ERROR_ALARM_NOT_ENABLED")
}

func TestCreateAlarmTool_Defaults(t *testing.T) {
	srv, store := newAlarmWriteServer()
	ctx, logs := capturedLogger()
	ctx = context.WithValue(ctx, web.ContextKeyRequestorId, "test-user-id")

	resp, err := (&CreateAlarmTool{}).Execute(ctx, srv, &model.ToolRequest{SessionId: "session-1", Params: json.RawMessage(alarmParams(createAlarmBase, nil))})
	result := alarmWriteResultOf(t, resp, err)

	require.True(t, result.Saved)
	assert.True(t, result.Changed)
	assert.Nil(t, result.Problem)
	assert.False(t, result.UnknownNodeId)
	expected := model.Alarm{
		ID:              "generated-alarm-id",
		Name:            "High CPU",
		Enabled:         true,
		Metric:          "cpu",
		MetricKey:       "cpu_used",
		Operator:        "gt",
		Threshold:       "90",
		DurationSeconds: 120,
		Severity:        "high",
		ClearedSeverity: "info",
	}
	assert.Equal(t, expected, *result.Alarm)
	assert.Equal(t, []model.Alarm{expected}, store.Alarms)

	require.Len(t, logs.Entries, 1)
	assert.Equal(t, "Alarm created by Onion AI", logs.Entries[0].Message)
	assert.Equal(t, "generated-alarm-id", logs.Entries[0].Fields.Get("alarmId"))
	assert.Equal(t, "High CPU", logs.Entries[0].Fields.Get("alarmName"))
	assert.Equal(t, "session-1", logs.Entries[0].Fields.Get("sessionId"))
}

func TestCreateAlarmTool_Refusals(t *testing.T) {
	tests := []struct {
		name      string
		overrides map[string]any
		field     string
	}{
		{"wrongly cased metric", map[string]any{"metric": "CPU"}, "metric"},
		{"unknown metric", map[string]any{"metric": "temperature"}, "metric"},
		{"wrongly cased key", map[string]any{"metric": "disk", "metricKey": "DISK_USED_NSM"}, "metricKey"},
		{"another metric's key", map[string]any{"metricKey": "disk_used_nsm"}, "metricKey"},
		{"no key on a multi-key metric", map[string]any{"metric": "disk"}, "metricKey"},
		{"unknown severity", map[string]any{"severity": "urgent"}, "severity"},
		{"unknown cleared severity", map[string]any{"clearedSeverity": "loud"}, "clearedSeverity"},
		{"unknown destination", map[string]any{"destinations": []string{"soc-bell", "pager"}}, "destinations"},
		{"contains on a numeric metric", map[string]any{"operator": "contains"}, "operator"},
		{"gt on a boolean metric", map[string]any{"metric": "os_needs_restart", "threshold": "true"}, "operator"},
		{"NaN", map[string]any{"threshold": "NaN"}, "threshold"},
		{"hex", map[string]any{"threshold": "0x1p10"}, "threshold"},
		{"exponent", map[string]any{"threshold": "9e1"}, "threshold"},
		{"invisible threshold", map[string]any{"threshold": "9​0"}, "threshold"},
		{"number threshold", map[string]any{"threshold": 90}, "threshold"},
		{"invisible name", map[string]any{"name": "High​CPU"}, "name"},
		{"name over the byte limit", map[string]any{"name": strings.Repeat("é", model.MAX_ALARM_NAME_LEN/2+1)}, ""},
		{"note over the byte limit", map[string]any{"note": strings.Repeat("x", model.MAX_ALARM_NOTE_LEN+1)}, ""},
		{"invisible nodeId", map[string]any{"nodeId": "sensor​-01"}, "nodeId"},
		{"invisible note", map[string]any{"note": "watch‮this"}, "note"},
		{"recipients", map[string]any{"recipients": []string{"user-1"}}, "recipients"},
		{"id", map[string]any{"id": "mine"}, "id"},
		{"folded key", map[string]any{"threshold": nil, "threſhold": "90"}, "threſhold"},
		{"negative duration", map[string]any{"durationSeconds": -1}, ""},
		{"missing name", map[string]any{"name": nil}, ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv, store := newAlarmWriteServer()
			result := runCreateAlarm(t, srv, alarmParams(createAlarmBase, test.overrides))
			assertAlarmRefused(t, result, toolProblemParameterInvalid, test.field)
			assert.Empty(t, store.Alarms)
		})
	}
}

func TestCreateAlarmTool_NameInUse(t *testing.T) {
	srv, store := newAlarmWriteServer(model.Alarm{ID: "a1", Name: " high  cpu"}, model.Alarm{ID: "a2", Name: "Disk"})
	result := runCreateAlarm(t, srv, alarmParams(createAlarmBase, nil))
	assertAlarmRefused(t, result, toolProblemNameInUse, "name")
	assert.Equal(t, []string{"a1"}, result.Problem.Ids)
	assert.Len(t, store.Alarms, 2)
}

func TestCreateAlarmTool_Normalization(t *testing.T) {
	tests := []struct {
		name      string
		overrides map[string]any
		check     func(t *testing.T, alarm *model.Alarm)
	}{
		{"severity", map[string]any{"severity": "High ", "clearedSeverity": " LOW"}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, "high", a.Severity)
			assert.Equal(t, "low", a.ClearedSeverity)
		}},
		{"symbol operator", map[string]any{"operator": ">"}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, "gt", a.Operator)
		}},
		{"zero duration", map[string]any{"durationSeconds": 0}, func(t *testing.T, a *model.Alarm) {
			assert.Zero(t, a.DurationSeconds)
		}},
		{"no cleared notification", map[string]any{"clearedSeverity": "none"}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, "none", a.ClearedSeverity)
		}},
		{"empty cleared severity", map[string]any{"clearedSeverity": ""}, func(t *testing.T, a *model.Alarm) {
			assert.Empty(t, a.ClearedSeverity)
		}},
		{"system routing", map[string]any{"destinations": []string{}}, func(t *testing.T, a *model.Alarm) {
			assert.Empty(t, a.Destinations)
		}},
		{"known destinations", map[string]any{"destinations": []string{"soc-bell", "email"}}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, []string{"soc-bell", "email"}, a.Destinations)
		}},
		{"repeated destinations", map[string]any{"destinations": []string{"email", "soc-bell", "email"}}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, []string{"email", "soc-bell"}, a.Destinations)
		}},
		{"all nodes", map[string]any{"nodeId": "All"}, func(t *testing.T, a *model.Alarm) {
			assert.Empty(t, a.NodeID)
		}},
		{"node ID case", map[string]any{"nodeId": " Sensor-01"}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, "sensor-01", a.NodeID)
		}},
		{"two-line note", map[string]any{"note": "line one\nline two"}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, "line one\nline two", a.Note)
		}},
		{"single-key metric", map[string]any{"metric": "memory"}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, "memory_used", a.MetricKey)
		}},
		{"multi-key metric", map[string]any{"metric": "disk", "metricKey": "disk_used_nsm"}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, "disk_used_nsm", a.MetricKey)
		}},
		{"boolean metric", map[string]any{"metric": "os_needs_restart", "operator": "eq", "threshold": "true"}, func(t *testing.T, a *model.Alarm) {
			assert.Equal(t, "osNeedsRestart", a.MetricKey)
		}},
		{"disabled", map[string]any{"enabled": false}, func(t *testing.T, a *model.Alarm) {
			assert.False(t, a.Enabled)
		}},
		{"null fields", map[string]any{"enabled": json.RawMessage("null"), "durationSeconds": json.RawMessage("null")}, func(t *testing.T, a *model.Alarm) {
			assert.True(t, a.Enabled)
			assert.Equal(t, 120, a.DurationSeconds)
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv, store := newAlarmWriteServer()
			result := runCreateAlarm(t, srv, alarmParams(createAlarmBase, test.overrides))
			require.True(t, result.Saved, result.Problem)
			require.Len(t, store.Alarms, 1)
			test.check(t, &store.Alarms[0])
		})
	}
}

func TestCreateAlarmTool_UnknownNode(t *testing.T) {
	srv, store := newAlarmWriteServer()
	result := runCreateAlarm(t, srv, alarmParams(createAlarmBase, map[string]any{"nodeId": "sensor-09"}))
	require.True(t, result.Saved)
	assert.True(t, result.UnknownNodeId)
	assert.Equal(t, "sensor-09", store.Alarms[0].NodeID)
}

func TestCreateAlarmTool_NodeTie(t *testing.T) {
	srv, store := newAlarmWriteServer()
	srv.Datastore = &listAlarmsDatastore{FakeDatastore: server.NewFakeDatastore(), nodes: []*model.Node{{Id: "Sensor-02"}, {Id: "sensor-02"}}}
	result := runCreateAlarm(t, srv, alarmParams(createAlarmBase, map[string]any{"nodeId": "SENSOR-02"}))
	assertAlarmRefused(t, result, toolProblemParameterInvalid, "nodeId")
	assert.Empty(t, store.Alarms)
}

func TestCreateAlarmTool_NoNotifier(t *testing.T) {
	srv, store := newAlarmWriteServer()
	srv.Notifier = nil
	result := runCreateAlarm(t, srv, alarmParams(createAlarmBase, map[string]any{"destinations": []string{"soc-bell"}}))
	assertAlarmRefused(t, result, toolProblemParameterInvalid, "destinations")

	result = runCreateAlarm(t, srv, alarmParams(createAlarmBase, map[string]any{"destinations": []string{}}))
	assert.True(t, result.Saved)
	assert.Len(t, store.Alarms, 1)
}

func TestCreateAlarmTool_StoreFailures(t *testing.T) {
	srv, store := newAlarmWriteServer()
	store.Err = errors.New("db down")
	_, err := (&CreateAlarmTool{}).Execute(listAlarmsContext(), srv, &model.ToolRequest{Params: json.RawMessage(alarmParams(createAlarmBase, nil))})
	assert.EqualError(t, err, "ERROR_ALARM_SAVE_FAILED")

	srv, store = newAlarmWriteServer()
	store.createErr = errors.New("write failed")
	ctx, logs := capturedLogger()
	ctx = context.WithValue(ctx, web.ContextKeyRequestorId, "test-user-id")
	_, err = (&CreateAlarmTool{}).Execute(ctx, srv, &model.ToolRequest{Params: json.RawMessage(alarmParams(createAlarmBase, nil))})
	assert.EqualError(t, err, "ERROR_ALARM_SAVE_FAILED")
	require.Len(t, logs.Entries, 1)
	assert.Equal(t, log.ErrorLevel, logs.Entries[0].Level)
}

func TestCreateAlarmTool_RefusalRecord(t *testing.T) {
	srv, _ := newAlarmWriteServer()
	ctx, logs := capturedLogger()
	ctx = context.WithValue(ctx, web.ContextKeyRequestorId, "test-user-id")
	params := alarmParams(createAlarmBase, map[string]any{"severity": "urgent"})

	resp, err := (&CreateAlarmTool{}).Execute(ctx, srv, &model.ToolRequest{Params: json.RawMessage(params)})
	require.NoError(t, err)
	assert.Equal(t, json.RawMessage(params), resp.Parameters)

	require.Len(t, logs.Entries, 1)
	assert.Equal(t, "Onion AI alarm create refused", logs.Entries[0].Message)
	assert.Equal(t, "severity", logs.Entries[0].Fields.Get("alarmProblemField"))
	assert.Equal(t, params, logs.Entries[0].Fields.Get("toolParameters"))

	raw, err := json.Marshal(resp.Result)
	require.NoError(t, err)
	assert.JSONEq(t, `{"saved":false,"changed":false,"alarm":null,"unknownNodeId":false,
		"problem":{"code":"PARAMETER_INVALID","field":"severity","value":"urgent","ids":[],"reason":"use one of critical, high, medium, low, info"}}`, string(raw))
}
