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
	"reflect"
	"strings"
	"testing"

	"github.com/security-onion-solutions/securityonion-soc/licensing"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/rbac"
	"github.com/security-onion-solutions/securityonion-soc/server"
	servermock "github.com/security-onion-solutions/securityonion-soc/server/mock"
	"github.com/security-onion-solutions/securityonion-soc/web"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type createScheduleFixture struct {
	store *servermock.MockSchedulestore
	srv   *server.Server
	ctx   context.Context
	logs  *memory.Handler
}

func newCreateScheduleFixture(t *testing.T, authorizer rbac.Authorizer, licensed bool, userId string) *createScheduleFixture {
	t.Cleanup(licensing.Shutdown)
	if licensed {
		licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")
	}
	store := servermock.NewMockSchedulestore(gomock.NewController(t))
	ctx, logs := capturedLogger()
	return &createScheduleFixture{
		store: store,
		srv:   &server.Server{Authorizer: authorizer, Schedulestore: store},
		ctx:   context.WithValue(ctx, web.ContextKeyRequestorId, userId),
		logs:  logs,
	}
}

func newAdminCreateScheduleFixture(t *testing.T) *createScheduleFixture {
	return newCreateScheduleFixture(t, permissionAuthorizer{"config/write": true}, true, "test-user-id")
}

// expectSave expects one read returning existing and one create, and returns what was saved.
func (f *createScheduleFixture) expectSave(existing []model.Schedule) *model.Schedule {
	captured := &model.Schedule{}
	f.store.EXPECT().GetSchedules(gomock.Any()).Return(existing, nil)
	f.store.EXPECT().CreateSchedule(gomock.Any(), gomock.Any()).DoAndReturn(func(ctx context.Context, s *model.Schedule) (*model.Schedule, error) {
		*captured = *s
		saved := *s
		saved.ID = uuid.New().String()
		return &saved, nil
	})
	return captured
}

func (f *createScheduleFixture) run(t *testing.T, params string) (*createScheduleResult, *model.ToolResponse) {
	resp, err := (&CreateScheduleTool{}).Execute(f.ctx, f.srv, &model.ToolRequest{
		SessionId: "session-1",
		ToolUseId: "tool-use-1",
		Params:    json.RawMessage(params),
	})
	require.NoError(t, err)
	return resp.Result.(*createScheduleResult), resp
}

func (f *createScheduleFixture) logged(message string) log.Fields {
	for _, entry := range f.logs.Entries {
		if entry.Message == message {
			return entry.Fields
		}
	}
	return nil
}

func assertRefused(t *testing.T, result *createScheduleResult, code string, field string) {
	t.Helper()
	assert.False(t, result.Saved)
	require.NotNil(t, result.Problem)
	assert.Equal(t, code, result.Problem.Code)
	assert.Equal(t, field, result.Problem.Field)
	assert.Nil(t, result.Schedule)
	assert.Nil(t, result.EvaluatedAt)
	assert.Empty(t, result.Id)
}

func TestCreateScheduleTool_Registration(t *testing.T) {
	tool := &CreateScheduleTool{}
	assert.Equal(t, "create_schedule", tool.GetName())
	assert.Contains(t, knownTools, "create_schedule")
	assert.NotEmpty(t, tool.GetDescription())
}

func TestCreateScheduleTool_Gates(t *testing.T) {
	ctx := context.WithValue(context.Background(), web.ContextKeyRequestorId, "test-user-id")
	req := &model.ToolRequest{Params: json.RawMessage(`{"name":"A"}`)}

	// The mock store fails the test on any call.
	t.Run("permission", func(t *testing.T) {
		f := newCreateScheduleFixture(t, permissionAuthorizer{"config/read": true}, true, "test-user-id")
		_, err := (&CreateScheduleTool{}).Execute(ctx, f.srv, req)
		assert.EqualError(t, err, "ERROR_PERMISSION_DENIED")
	})

	t.Run("license", func(t *testing.T) {
		f := newCreateScheduleFixture(t, permissionAuthorizer{"config/write": true}, false, "test-user-id")
		_, err := (&CreateScheduleTool{}).Execute(ctx, f.srv, req)
		assert.EqualError(t, err, "ERROR_ASSISTANT_NOTIFICATIONS_UNLICENSED")
	})
}

func TestCreateScheduleTool_DecodeProblems(t *testing.T) {
	tests := []struct {
		name   string
		params string
		field  string
		reason string
	}{
		{"id", `{"name":"A","id":"after-hours"}`, "id", "the store assigns the ID; leave id out"},
		{"unknown nested key", `{"name":"A","definitions":[{"type":"weekly","dayOfWeek":[1]}]}`, "", "dayOfWeek"},
		{"wrong type", `{"name":"A","definitions":[{"type":"weekly","daysOfWeek":["1"]}]}`, "definitions.0.daysOfWeek.0", ""},
		{"two objects", `{"name":"A"}{"name":"B"}`, "", "send one schedule per call"},
		{"string params", `""`, "", ""},
		{"array params", `[]`, "", ""},
		{"null params", `null`, "name", "schedule name cannot be empty"},
		{"zero bytes", ``, "", "no parameters; name is required"},
		{"cut after [", `{"name":"A","definitions":[`, "", "the parameters were cut off"},
		{"cut after ,", `{"name":"A",`, "", "the parameters were cut off"},
		{"cut after :", `{"name":`, "", "the parameters were cut off"},
		{"cut inside a string", `{"name":"Aft`, "", "the parameters were cut off"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newAdminCreateScheduleFixture(t)
			result, _ := f.run(t, test.params)
			assertRefused(t, result, scheduleProblemParameterInvalid, test.field)
			assert.Contains(t, result.Problem.Reason, test.reason)
		})
	}
}

func TestCreateScheduleTool_Times(t *testing.T) {
	definition := func(start string, end string) string {
		return fmt.Sprintf(`{"name":"A","definitions":[{"type":"daily","startTime":%q,"endTime":%q}]}`, start, end)
	}

	refused := []struct {
		params string
		field  string
		value  string
	}{
		{definition("9:00", "17:00"), "definitions.startTime", "9:00"},
		{definition("5:00 PM", "17:00"), "definitions.startTime", "5:00 PM"},
		{definition("09:00", "24:01"), "definitions.endTime", "24:01"},
		{definition("24:00", "08:00"), "definitions.startTime", "24:00"},
	}
	for _, test := range refused {
		f := newAdminCreateScheduleFixture(t)
		result, _ := f.run(t, test.params)
		assertRefused(t, result, scheduleProblemParameterInvalid, test.field)
		assert.Equal(t, test.value, result.Problem.Value)
		assert.Equal(t, "use HH:MM, such as 09:00", result.Problem.Reason)
	}

	for _, params := range []string{
		definition("09:00", "23:59"),
		definition("17:00", "24:00"),
		`{"name":"A","definitions":[{"type":"daily","allDay":true}]}`,
	} {
		f := newAdminCreateScheduleFixture(t)
		f.expectSave(nil)
		result, _ := f.run(t, params)
		assert.True(t, result.Saved, params)
	}
}

func TestCreateScheduleTool_StrictModeNulls(t *testing.T) {
	f := newAdminCreateScheduleFixture(t)
	saved := f.expectSave(nil)
	result, _ := f.run(t, `{"name":"A","description":null,"timezone":null,"enabled":null,"definitions":null,"excludeScheduleIds":null,"approvalMessage":null}`)
	assert.True(t, result.Saved)
	assert.True(t, saved.Enabled)
	assert.Empty(t, saved.Definitions)

	f = newAdminCreateScheduleFixture(t)
	saved = f.expectSave(nil)
	result, _ = f.run(t, `{"name":"A","definitions":[null]}`)
	assert.True(t, result.Saved)
	assert.Equal(t, []model.ScheduleDefinition{{}}, saved.Definitions)

	f = newAdminCreateScheduleFixture(t)
	saved = f.expectSave(nil)
	result, _ = f.run(t, `{"name":"A","definitions":[{"type":"weekly","startTime":null,"endTime":null,"allDay":true,
		"daysOfWeek":[1],"daysOfMonth":null,"weekNumbers":null,"months":null}]}`)
	assert.True(t, result.Saved)
	assert.Equal(t, []model.ScheduleDefinition{{Type: "weekly", AllDay: true, DaysOfWeek: []int{1}}}, saved.Definitions)
}

func TestCreateScheduleTool_Timezones(t *testing.T) {
	accepted := append([]string{"", "America/New_York"}, scheduleUTCAliases...)
	for _, timezone := range accepted {
		f := newAdminCreateScheduleFixture(t)
		saved := f.expectSave(nil)
		result, _ := f.run(t, fmt.Sprintf(`{"name":"A","timezone":%q}`, timezone))
		assert.True(t, result.Saved, timezone)
		assert.Equal(t, timezone, saved.Timezone)
	}

	refused := map[string]string{
		"EST":                    scheduleRegionReason,
		"EST5EDT":                scheduleRegionReason,
		"Japan":                  scheduleRegionReason,
		"Etc/GMT+5":              scheduleRegionReason,
		"Etc/GMT-14":             scheduleRegionReason,
		"Local":                  scheduleRegionReason,
		"posix/EST":              scheduleRegionReason,
		"right/America/New_York": scheduleRegionReason,
		"SystemV/EST5EDT":        scheduleRegionReason,
		"./EST":                  scheduleRegionReason,
		"./Etc/GMT+5":            scheduleRegionReason,
		"America//New_York":      scheduleRegionReason,
		"America/Eastern":        "unknown timezone; use a region name such as America/New_York",
	}
	for timezone, reason := range refused {
		f := newAdminCreateScheduleFixture(t)
		result, _ := f.run(t, fmt.Sprintf(`{"name":"A","timezone":%q}`, timezone))
		assertRefused(t, result, scheduleProblemParameterInvalid, "timezone")
		assert.Equal(t, reason, result.Problem.Reason, timezone)
		assert.Equal(t, timezone, result.Problem.Value)
	}
}

func TestCreateScheduleTool_NamesAndDescriptions(t *testing.T) {
	refused := []struct {
		name        string
		description string
		field       string
	}{
		{"", "", "name"},
		{"   ", "", "name"},
		{strings.Repeat("a", model.MAX_SCHEDULE_NAME_LEN+1), "", "name"},
		{"A", strings.Repeat("a", model.MAX_SCHEDULE_DESCRIPTION_LEN+1), "description"},
		{"After\U0000200BHours", "", "name"},
		{"After\U0000202EHours", "", "name"},
		{"After\U0000FE0FHours", "", "name"},
		{"After\U0000034FHours", "", "name"},
		{"After\U00003164Hours", "", "name"},
		{"After\U00002800Hours", "", "name"},
		{"After\tHours", "", "name"},
		{"A", "Before\U0000202Eafter", "description"},
	}
	for _, test := range refused {
		f := newAdminCreateScheduleFixture(t)
		params, _ := json.Marshal(map[string]string{"name": test.name, "description": test.description})
		result, _ := f.run(t, string(params))
		assertRefused(t, result, scheduleProblemParameterInvalid, test.field)
		assert.Equal(t, test.name, result.Name)
	}

	f := newAdminCreateScheduleFixture(t)
	result, _ := f.run(t, "{\"name\":\"A\",\"description\":\"\U000026A0\U0000FE0F After hours\"}")
	assertRefused(t, result, scheduleProblemParameterInvalid, "description")
	assert.Equal(t, "remove U+FE0F at character 2; invisible characters aren't allowed", result.Problem.Reason)
	assert.Equal(t, "U+FE0F", result.Problem.Value)

	for _, test := range []struct{ name, description string }{
		{strings.Repeat("a", model.MAX_SCHEDULE_NAME_LEN), strings.Repeat("a", model.MAX_SCHEDULE_DESCRIPTION_LEN)},
		{"A", "Line one\nLine\ttwo"},
	} {
		f := newAdminCreateScheduleFixture(t)
		f.expectSave(nil)
		params, _ := json.Marshal(map[string]string{"name": test.name, "description": test.description})
		result, _ := f.run(t, string(params))
		assert.True(t, result.Saved)
	}
}

func TestCreateScheduleTool_DuplicateNames(t *testing.T) {
	refuse := func(existing []model.Schedule, name string, ids ...string) {
		t.Helper()
		f := newAdminCreateScheduleFixture(t)
		f.store.EXPECT().GetSchedules(gomock.Any()).Return(existing, nil)
		params, _ := json.Marshal(map[string]string{"name": name})
		result, _ := f.run(t, string(params))
		assertRefused(t, result, scheduleProblemNameInUse, "name")
		assert.Equal(t, ids, result.Problem.Ids, name)
		assert.Equal(t, name, result.Problem.Value)
	}

	afterHours := []model.Schedule{{ID: "s1", Name: "After Hours"}}
	refuse(afterHours, " after hours ", "s1")
	refuse(afterHours, "After  Hours", "s1")
	refuse(afterHours, "After Hours", "s1")
	refuse(afterHours, "After\U000000A0Hours", "s1")
	refuse(afterHours, "After\U00002003Hours", "s1")
	refuse([]model.Schedule{{ID: "s1", Name: "After Hours"}, {ID: "s2", Name: "after hours"}}, "AFTER HOURS", "s1", "s2")
	refuse([]model.Schedule{{ID: "s1", Name: "Été"}}, "été", "s1")
	refuse([]model.Schedule{{ID: "s1", Name: "\U000000C9t\U000000E9"}}, "E\U00000301te\U00000301", "s1")
	refuse([]model.Schedule{{ID: "s1", Name: " After  Hours "}, {ID: "s2", Name: "After Hours"}}, "after hours", "s1", "s2")

	invisibleSaved := []model.Schedule{{ID: "s1", Name: "After Hours\U0000200B"}, {ID: "s2", Name: "After\U000000ADHours"}}
	refuse(invisibleSaved, "After Hours", "s1")
	refuse(invisibleSaved, "AfterHours", "s2")

	f := newAdminCreateScheduleFixture(t)
	f.expectSave(afterHours)
	result, _ := f.run(t, `{"name":"Business Hours"}`)
	assert.True(t, result.Saved)
}

func TestCreateScheduleTool_Exclusions(t *testing.T) {
	existing := []model.Schedule{{ID: "holidays", Name: "Holidays", Enabled: true}, {ID: "blackout", Name: "Blackout"}}

	f := newAdminCreateScheduleFixture(t)
	f.store.EXPECT().GetSchedules(gomock.Any()).Return(existing, nil)
	result, _ := f.run(t, `{"name":"A","excludeScheduleIds":["holidays","missing"]}`)
	assertRefused(t, result, scheduleProblemExclusionNotFound, "excludeScheduleIds")
	assert.Equal(t, []string{"missing"}, result.Problem.Ids)

	f = newAdminCreateScheduleFixture(t)
	result, _ = f.run(t, `{"name":"A","excludeScheduleIds":["holidays","holidays"]}`)
	assertRefused(t, result, scheduleProblemParameterInvalid, "excludeScheduleIds")
	assert.Equal(t, "holidays", result.Problem.Value)

	f = newAdminCreateScheduleFixture(t)
	saved := f.expectSave(existing)
	result, _ = f.run(t, `{"name":"A","excludeScheduleIds":["holidays","blackout"]}`)
	assert.True(t, result.Saved)
	assert.Equal(t, []string{"holidays", "blackout"}, saved.ExcludeScheduleIDs)
	// The holidays schedule is always active, so it suppresses the new one.
	assert.False(t, result.Schedule.ActiveNow)
}

func TestCreateScheduleTool_Mapping(t *testing.T) {
	existing := []model.Schedule{{ID: "holidays", Name: "Holidays"}}
	f := newAdminCreateScheduleFixture(t)
	saved := f.expectSave(existing)

	result, _ := f.run(t, `{
		"name": "Coverage", "description": "Every kind", "timezone": "America/New_York", "enabled": false,
		"definitions": [
			{"type": "daily", "startTime": "08:00", "endTime": "17:00"},
			{"type": "weekly", "startTime": "17:00", "endTime": "24:00", "daysOfWeek": [1, 5]},
			{"type": "monthly", "allDay": true, "daysOfMonth": [1, -1], "weekNumbers": [2], "daysOfWeek": [3]},
			{"type": "annually", "allDay": true, "months": [12], "daysOfMonth": [25]}
		],
		"excludeScheduleIds": ["holidays"],
		"approvalMessage": "Create Coverage"
	}`)
	require.True(t, result.Saved)

	assert.Equal(t, model.Schedule{
		Name:        "Coverage",
		Description: "Every kind",
		Timezone:    "America/New_York",
		Enabled:     false,
		Definitions: []model.ScheduleDefinition{
			{Type: "daily", StartTime: "08:00", EndTime: "17:00"},
			{Type: "weekly", StartTime: "17:00", EndTime: "24:00", DaysOfWeek: []int{1, 5}},
			{Type: "monthly", AllDay: true, DaysOfMonth: []int{1, -1}, WeekNumbers: []int{2}, DaysOfWeek: []int{3}},
			{Type: "annually", AllDay: true, Months: []int{12}, DaysOfMonth: []int{25}},
		},
		ExcludeScheduleIDs: []string{"holidays"},
	}, *saved)
	assert.False(t, result.Schedule.ActiveNow)
}

func TestCreateScheduleTool_Enabled(t *testing.T) {
	for params, enabled := range map[string]bool{
		`{"name":"A"}`:                 true,
		`{"name":"A","enabled":null}`:  true,
		`{"name":"A","enabled":true}`:  true,
		`{"name":"A","enabled":false}`: false,
	} {
		f := newAdminCreateScheduleFixture(t)
		saved := f.expectSave(nil)
		result, _ := f.run(t, params)
		require.True(t, result.Saved, params)
		assert.Equal(t, enabled, saved.Enabled, params)
		// With no definitions the schedule is active exactly when it's enabled.
		assert.Equal(t, enabled, result.Schedule.ActiveNow, params)
	}
}

func TestCreateScheduleTool_StoreFailures(t *testing.T) {
	f := newAdminCreateScheduleFixture(t)
	f.store.EXPECT().GetSchedules(gomock.Any()).Return(nil, errors.New("db down"))
	_, err := (&CreateScheduleTool{}).Execute(f.ctx, f.srv, &model.ToolRequest{Params: json.RawMessage(`{"name":"A"}`)})
	assert.EqualError(t, err, "ERROR_SCHEDULE_CREATE_FAILED")

	f = newAdminCreateScheduleFixture(t)
	f.store.EXPECT().GetSchedules(gomock.Any()).Return(nil, nil)
	f.store.EXPECT().CreateSchedule(gomock.Any(), gomock.Any()).Return(nil, errors.New("write failed"))
	_, err = (&CreateScheduleTool{}).Execute(f.ctx, f.srv, &model.ToolRequest{Params: json.RawMessage(`{"name":"A"}`)})
	assert.EqualError(t, err, "ERROR_SCHEDULE_CREATE_FAILED")
}

func TestCreateScheduleTool_Success(t *testing.T) {
	existing := []model.Schedule{{ID: "other", Name: "Other", Enabled: true}}
	f := newAdminCreateScheduleFixture(t)
	f.expectSave(existing)

	result, resp := f.run(t, `{"name":"Always"}`)
	require.True(t, result.Saved)
	assert.Nil(t, result.Problem)
	assert.Equal(t, "Always", result.Name)
	require.NoError(t, uuid.Validate(result.Id))
	require.NotNil(t, result.EvaluatedAt)
	assert.Equal(t, "UTC", result.EvaluatedAt.Location().String())

	expected := listSchedule(append(existing, result.Schedule.Schedule), result.Schedule.Schedule, *result.EvaluatedAt)
	assert.Equal(t, expected, *result.Schedule)
	assert.True(t, result.Schedule.ActiveNow)
	assert.Equal(t, result.Id, result.Schedule.ID)

	assert.Equal(t, "test-user-id", resp.OnBehalfOfUser)
	fields := f.logged("Schedule created by Onion AI")
	require.NotNil(t, fields)
	assert.Equal(t, result.Id, fields["scheduleId"])
	assert.Equal(t, "session-1", fields["sessionId"])
	assert.Equal(t, "test-user-id", fields["userId"])
}

func TestCreateScheduleTool_Automated(t *testing.T) {
	f := newCreateScheduleFixture(t, permissionAuthorizer{"config/write": true}, true, server.SYSTEM_ID)
	f.expectSave(nil)
	result, resp := f.run(t, `{"name":"A"}`)
	assert.True(t, result.Saved)
	assert.Equal(t, server.SYSTEM_ID, resp.OnBehalfOfUser)
}

func TestCreateScheduleTool_MarshalledResults(t *testing.T) {
	raw, err := json.Marshal(notSaved("A", &createScheduleProblem{Code: scheduleProblemParameterInvalid}))
	require.NoError(t, err)
	assert.JSONEq(t, `{"saved":false,"id":"","name":"A","schedule":null,"evaluatedAt":null,
		"problem":{"code":"PARAMETER_INVALID","field":"","value":"","ids":[],"reason":""}}`, string(raw))

	f := newAdminCreateScheduleFixture(t)
	f.expectSave(nil)
	result, _ := f.run(t, `{"name":"A"}`)
	raw, err = json.Marshal(result)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"problem":null`)
}

func TestCreateScheduleTool_RefusalRecords(t *testing.T) {
	params := `{"name":"A","timezone":"EST"}`
	f := newAdminCreateScheduleFixture(t)
	_, resp := f.run(t, params)
	assert.Equal(t, json.RawMessage(params), resp.Parameters)
	fields := f.logged("Onion AI schedule create refused: invalid parameter")
	require.NotNil(t, fields)
	assert.Equal(t, "timezone", fields["scheduleProblemField"])
	assert.Equal(t, scheduleRegionReason, fields["scheduleProblemReason"])
	assert.Equal(t, params, fields["toolParameters"])

	params = `{"name":"Taken"}`
	f = newAdminCreateScheduleFixture(t)
	f.store.EXPECT().GetSchedules(gomock.Any()).Return([]model.Schedule{{ID: "s1", Name: "Taken"}}, nil)
	_, resp = f.run(t, params)
	assert.Equal(t, json.RawMessage(params), resp.Parameters)
	fields = f.logged("Onion AI schedule create refused: name in use")
	require.NotNil(t, fields)
	assert.Equal(t, "s1", fields["scheduleId"])
}

func jsonNames(value any) []string {
	names := []string{}
	typ := reflect.TypeOf(value)
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		names = append(names, name)
	}
	return names
}

func TestCreateScheduleTool_Schema(t *testing.T) {
	schema := (&CreateScheduleTool{}).GetSchema().Json
	require.NotNil(t, schema)
	assert.Equal(t, []string{"name"}, schema.Required)
	assert.Contains(t, schema.Properties, approvalMessageParam)
	assert.Contains(t, schema.Properties["name"].Description, fmt.Sprintf("at most %d", model.MAX_SCHEDULE_NAME_LEN))
	assert.Contains(t, schema.Properties["description"].Description, fmt.Sprintf("at most %d", model.MAX_SCHEDULE_DESCRIPTION_LEN))

	// Strict mode accepts only {} for an object property without Items.
	var checkItems func(props map[string]model.ToolSchemaProperty)
	checkItems = func(props map[string]model.ToolSchemaProperty) {
		for name, prop := range props {
			if prop.Type == "object" || prop.Type == "array" {
				assert.NotEmpty(t, prop.Items, name)
			}
			checkItems(prop.Items)
		}
	}
	checkItems(schema.Properties)

	// Every model field is declared, or refused as id is; a field added later fails here.
	schemaNames := []string{}
	for name := range schema.Properties {
		if name != approvalMessageParam {
			schemaNames = append(schemaNames, name)
		}
	}
	assert.ElementsMatch(t, append(schemaNames, "id"), jsonNames(model.Schedule{}))

	definitionNames := []string{}
	for name := range schema.Properties["definitions"].Items["definition"].Items {
		definitionNames = append(definitionNames, name)
	}
	assert.ElementsMatch(t, definitionNames, jsonNames(model.ScheduleDefinition{}))
}
