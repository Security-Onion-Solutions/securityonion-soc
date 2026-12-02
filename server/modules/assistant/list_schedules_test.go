// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/config"
	"github.com/security-onion-solutions/securityonion-soc/licensing"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/rbac"
	"github.com/security-onion-solutions/securityonion-soc/server"
	servermock "github.com/security-onion-solutions/securityonion-soc/server/mock"
	"github.com/security-onion-solutions/securityonion-soc/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestListSchedulesTool_Registration(t *testing.T) {
	tool := &ListSchedulesTool{}
	assert.Equal(t, "list_schedules", tool.GetName())
	assert.Contains(t, knownTools, "list_schedules")
	assert.NotEmpty(t, tool.GetDescription())

	schema := tool.GetSchema()
	require.NotNil(t, schema.Json)
	assert.Equal(t, "object", schema.Json.Type)
	assert.NotNil(t, schema.Json.Properties)
	assert.Empty(t, schema.Json.Properties)
	assert.Empty(t, schema.Json.Required)
}

func runListSchedules(t *testing.T, authorizer rbac.Authorizer, licensed bool, store server.Schedulestore) (*model.ToolResponse, error) {
	defer licensing.Shutdown()
	if licensed {
		licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")
	}
	ctx := context.WithValue(context.Background(), web.ContextKeyRequestorId, server.SYSTEM_ID)
	// No Notifier: the tool doesn't need the notify module.
	srv := &server.Server{Config: &config.ServerConfig{}, Authorizer: authorizer, Schedulestore: store}
	return (&ListSchedulesTool{}).Execute(ctx, srv, &model.ToolRequest{Params: json.RawMessage(`{}`)})
}

func TestListSchedulesTool_Failures(t *testing.T) {
	ctrl := gomock.NewController(t)
	store := servermock.NewMockSchedulestore(ctrl)
	admin := permissionAuthorizer{"config/read": true}

	// Permission is checked before the license.
	_, err := runListSchedules(t, permissionAuthorizer{"notifications/write": true}, false, store)
	assert.EqualError(t, err, "ERROR_PERMISSION_DENIED")

	_, err = runListSchedules(t, admin, false, store)
	assert.EqualError(t, err, "ERROR_ASSISTANT_NOTIFICATIONS_UNLICENSED")

	store.EXPECT().GetSchedules(gomock.Any()).Return(nil, errors.New("db down"))
	_, err = runListSchedules(t, admin, true, store)
	assert.EqualError(t, err, "ERROR_SCHEDULE_QUERY_FAILED")
}

func TestListSchedulesTool_Empty(t *testing.T) {
	ctrl := gomock.NewController(t)
	store := servermock.NewMockSchedulestore(ctrl)
	store.EXPECT().GetSchedules(gomock.Any()).Return([]model.Schedule{}, nil)

	resp, err := runListSchedules(t, permissionAuthorizer{"config/read": true}, true, store)
	require.NoError(t, err)

	raw, err := json.Marshal(resp.Result)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	assert.Equal(t, []any{}, decoded["schedules"])
}

func TestListSchedulesTool_Result(t *testing.T) {
	allDay := []model.ScheduleDefinition{{Type: model.ScheduleTypeDaily, AllDay: true}}
	schedules := []model.Schedule{
		{ID: "work", Name: "Work", Enabled: true, Timezone: "America/New_York", Definitions: allDay, ExcludeScheduleIDs: []string{"holiday"}},
		{ID: "always", Name: "Always", Description: "No definitions", Enabled: true},
		{ID: "off", Name: "Off", Enabled: false, Definitions: allDay},
		{ID: "holiday", Name: "Holiday", Enabled: true, Timezone: "UTC", Definitions: allDay},
	}

	ctrl := gomock.NewController(t)
	store := servermock.NewMockSchedulestore(ctrl)
	store.EXPECT().GetSchedules(gomock.Any()).Return(schedules, nil)

	resp, err := runListSchedules(t, permissionAuthorizer{"config/read": true}, true, store)
	require.NoError(t, err)
	assert.Equal(t, server.SYSTEM_ID, resp.OnBehalfOfUser)

	result := resp.Result.(*listSchedulesResult)
	assert.Equal(t, time.UTC, result.EvaluatedAt.Location())

	ids := []string{}
	active := map[string]bool{}
	for _, entry := range result.Schedules {
		ids = append(ids, entry.ID)
		active[entry.ID] = entry.ActiveNow
	}
	assert.Equal(t, []string{"work", "always", "off", "holiday"}, ids)
	assert.Equal(t, map[string]bool{"always": true, "holiday": true, "off": false, "work": false}, active)

	// Each entry is the stored schedule's JSON plus activeNow.
	for i, entry := range result.Schedules {
		raw, err := json.Marshal(entry)
		require.NoError(t, err)

		var expected map[string]any
		stored, err := json.Marshal(entry.Schedule)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(stored, &expected))
		expected["activeNow"] = entry.ActiveNow
		want, err := json.Marshal(expected)
		require.NoError(t, err)

		assert.JSONEq(t, string(want), string(raw), "entry %d", i)
	}

	raw, err := json.Marshal(result.Schedules[1])
	require.NoError(t, err)
	assert.JSONEq(t, `{"id":"always","name":"Always","description":"No definitions","enabled":true,"timezone":"","definitions":null,"activeNow":true}`, string(raw))
}

func TestListSchedule_FixedTime(t *testing.T) {
	weekdayMornings := model.Schedule{
		ID:          "mornings",
		Enabled:     true,
		Timezone:    "UTC",
		Definitions: []model.ScheduleDefinition{{Type: model.ScheduleTypeWeekly, DaysOfWeek: []int{1}, StartTime: "08:00", EndTime: "12:00"}},
	}
	schedules := []model.Schedule{weekdayMornings}

	// 2026-09-14 is a Monday.
	inside := listSchedule(schedules, weekdayMornings, time.Date(2026, 9, 14, 9, 0, 0, 0, time.UTC))
	assert.True(t, inside.ActiveNow)
	assert.Equal(t, weekdayMornings, inside.Schedule)

	outside := listSchedule(schedules, weekdayMornings, time.Date(2026, 9, 14, 13, 0, 0, 0, time.UTC))
	assert.False(t, outside.ActiveNow)
}
