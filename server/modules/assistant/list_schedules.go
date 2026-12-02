// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package assistant

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/licensing"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/web"

	"github.com/apex/log"
)

func init() {
	t := &ListSchedulesTool{}
	knownTools[t.GetName()] = t
}

type ListSchedulesTool struct{}

func (t *ListSchedulesTool) GetName() string {
	return "list_schedules"
}

func (t *ListSchedulesTool) GetDescription() string {
	return `List every activation schedule. A schedule is suppressed while any schedule in
	its excludeScheduleIds is active, and a disabled schedule is never active; an enabled
	schedule with no definitions is always active unless an exclusion is. activeNow is whether
	the schedule is active at evaluatedAt; it doesn't say whether anything using the schedule,
	such as a notification destination, would act.
	A missing or null field is empty. An empty timezone, or one that isn't a valid IANA name, is
	evaluated as UTC.
	Times are HH:MM, 24-hour, in the schedule's timezone, compared as text, so an unpadded 9:00
	sorts after 17:00; an endTime of 24:00 is the end of the day. A start after the end crosses
	midnight, and the part after midnight belongs to the day the window started: a
	Monday-Friday 17:00-08:00 window covers Saturday 03:00 but not Monday 03:00. A definition
	whose start equals its end, unless allDay, is never active. daysOfWeek lists the days a
	window starts and uses 0 for Sunday; weekNumbers without daysOfWeek adds no days
	(daysOfMonth still apply). A weekly definition with no daysOfWeek, a monthly one with no
	daysOfMonth and no weekNumbers, an annually one with no months, a definition of unknown
	type, and a non-allDay definition missing startTime or endTime match no day. In monthly and
	annually definitions, daysOfWeek counts only with weekNumbers. An annually definition with
	months but no daysOfMonth and no weekNumbers covers every day of those months; with
	weekNumbers but no daysOfWeek and no daysOfMonth it matches no day. weekNumbers N with a
	daysOfWeek day D matches the Nth D of the month (days 1-7 hold the first, 8-14 the second,
	and so on), and -1 the last D; -1 in daysOfMonth is the last day. months run from 1
	(January) to 12. Only administrators may list schedules.`
}

func (t *ListSchedulesTool) GetSchema() model.JSONSchema {
	return model.JSONSchema{
		Json: &model.ToolSchema{
			Type:       "object",
			Properties: map[string]model.ToolSchemaProperty{},
		},
	}
}

type listSchedulesResult struct {
	Schedules   []listedSchedule `json:"schedules"`
	EvaluatedAt time.Time        `json:"evaluatedAt"`
}

// listedSchedule is a stored schedule plus whether it is active at evaluatedAt.
type listedSchedule struct {
	model.Schedule
	ActiveNow bool `json:"activeNow"`
}

// listSchedule builds one entry; schedules is the full list, for exclusions.
func listSchedule(schedules []model.Schedule, s model.Schedule, now time.Time) listedSchedule {
	activeNow, _ := model.IsScheduleIDActive(schedules, s.ID, now)
	return listedSchedule{Schedule: s, ActiveNow: activeNow}
}

func (t *ListSchedulesTool) Execute(ctx context.Context, srv *server.Server, req *model.ToolRequest) (result *model.ToolResponse, err error) {
	logger := log.FromContext(ctx).WithFields(log.Fields{
		"sessionId": req.SessionId,
		"toolUseId": req.ToolUseId,
	})

	err = srv.CheckAuthorized(ctx, "read", "config")
	if err != nil {
		logger.WithError(err).Error("user is not authorized to list schedules")
		return nil, errors.New("ERROR_PERMISSION_DENIED")
	}

	if !licensing.IsEnabled(licensing.FEAT_NTF) {
		logger.Error("no active license with notifications enabled")
		return nil, errors.New("ERROR_ASSISTANT_NOTIFICATIONS_UNLICENSED")
	}

	start := time.Now()
	now := start.UTC()
	result = &model.ToolResponse{
		ToolName:       t.GetName(),
		OnBehalfOfUser: ctx.Value(web.ContextKeyRequestorId).(string),
	}

	schedules, err := srv.Schedulestore.GetSchedules(ctx)
	if err != nil {
		logger.WithError(err).Error("unable to read schedules")
		return nil, errors.New("ERROR_SCHEDULE_QUERY_FAILED")
	}

	sorted := slices.SortedFunc(slices.Values(schedules), func(a, b model.Schedule) int {
		return strings.Compare(a.ID, b.ID)
	})
	listed := make([]listedSchedule, 0, len(sorted))
	for _, s := range sorted {
		listed = append(listed, listSchedule(schedules, s, now))
	}

	result.Result = &listSchedulesResult{Schedules: listed, EvaluatedAt: now}
	result.TimeToExecute = time.Since(start)

	return result, nil
}
