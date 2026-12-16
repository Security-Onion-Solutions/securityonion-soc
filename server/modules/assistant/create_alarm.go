// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package assistant

import (
	"context"
	"fmt"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/web"

	"github.com/apex/log"
)

func init() {
	t := &CreateAlarmTool{}
	knownTools[t.GetName()] = t
}

type CreateAlarmTool struct{}

func (t *CreateAlarmTool) GetName() string {
	return "create_alarm"
}

func (t *CreateAlarmTool) GetDescription() string {
	return fmt.Sprintf(`Create a metric alarm, which notifies when a node's metric meets the condition for
	durationSeconds. Omitted, enabled is true, durationSeconds is %d and clearedSeverity is %s.
	`, alarmDefaultDurationSeconds, alarmDefaultClearedSeverity) + alarmWriteRules
}

func (t *CreateAlarmTool) GetSchema() model.JSONSchema {
	properties := alarmSchemaProperties()
	properties[approvalMessageParam] = model.ToolSchemaProperty{
		Type:        "string",
		Description: "Shown to the user when they're asked to approve this call. In one sentence, name the alarm and its condition.",
	}

	return model.JSONSchema{
		Json: &model.ToolSchema{
			Type:       "object",
			Properties: properties,
			Required:   []string{"name", "metric", "operator", "threshold", "severity"},
		},
	}
}

type createAlarmArgs struct {
	model.Alarm
	Enabled         *bool  `json:"enabled"` // shadows Alarm.Enabled
	ApprovalMessage string `json:"approvalMessage"`
}

func (t *CreateAlarmTool) Execute(ctx context.Context, srv *server.Server, req *model.ToolRequest) (result *model.ToolResponse, err error) {
	logger := log.FromContext(ctx).WithFields(log.Fields{
		"sessionId": req.SessionId,
		"toolUseId": req.ToolUseId,
	})

	err = checkAlarmWriteAccess(ctx, srv, logger)
	if err != nil {
		return nil, err
	}

	userId := ctx.Value(web.ContextKeyRequestorId).(string)
	result = &model.ToolResponse{
		ToolName:       t.GetName(),
		OnBehalfOfUser: userId,
		Parameters:     req.Params,
	}

	start := time.Now()
	defer func() {
		if result != nil {
			result.TimeToExecute = time.Since(start)
		}
	}()

	raw, problem := decodeToolArgs(req.Params, t.GetSchema())
	args := &createAlarmArgs{}
	if problem == nil {
		problem = decodeAlarmFields(raw, args)
	}
	if problem != nil {
		logAlarmRefused(logger, req, problem, "Onion AI alarm create refused")
		result.Result = alarmNotSaved(problem)
		return result, nil
	}

	alarms, err := srv.Alarmstore.GetAlarms(ctx)
	if err != nil {
		return nil, alarmStoreFailure(logger, err, "", "unable to read alarms before creating one")
	}

	alarm := args.Alarm
	alarm.Enabled = args.Enabled == nil || *args.Enabled
	if _, given := raw["durationSeconds"]; !given {
		alarm.DurationSeconds = alarmDefaultDurationSeconds
	}
	if _, given := raw["clearedSeverity"]; !given {
		alarm.ClearedSeverity = alarmDefaultClearedSeverity
	}

	unknownNodeId, problem := prepareAlarmWrite(ctx, srv, &alarm, alarms, raw)
	if problem != nil {
		logAlarmRefused(logger, req, problem, "Onion AI alarm create refused")
		result.Result = alarmNotSaved(problem)
		return result, nil
	}

	saved, err := srv.Alarmstore.CreateAlarm(ctx, &alarm)
	if err != nil {
		return nil, alarmStoreFailure(logger, err, alarm.ID, "unable to create alarm")
	}

	logger.WithFields(log.Fields{
		"alarmId":   saved.ID,
		"alarmName": saved.Name,
		"userId":    userId,
	}).Info("Alarm created by Onion AI")

	result.Result = &alarmWriteResult{Saved: true, Changed: true, Alarm: saved, UnknownNodeId: unknownNodeId}
	return result, nil
}
