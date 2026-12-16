// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/server/modules/postgresmetrics"
	"github.com/security-onion-solutions/securityonion-soc/web"

	"github.com/apex/log"
)

func init() {
	t := &UpdateAlarmTool{}
	knownTools[t.GetName()] = t
}

type UpdateAlarmTool struct{}

func (t *UpdateAlarmTool) GetName() string {
	return "update_alarm"
}

func (t *UpdateAlarmTool) GetDescription() string {
	return `Tune an existing metric alarm, or turn it off or on. Give id, currentName and currentNodeId
	as list_alarms shows the alarm, and only the fields to change; everything else, recipients
	included, stays as stored.
	` + alarmWriteRules
}

func (t *UpdateAlarmTool) GetSchema() model.JSONSchema {
	all := alarmSchemaProperties()
	properties := map[string]model.ToolSchemaProperty{
		"id": {
			Type:        "string",
			Description: "The alarm's ID from list_alarms",
		},
		"currentName": {
			Type:        "string",
			Description: "The alarm's current name, from list_alarms",
		},
		"currentNodeId": {
			Type:        "string",
			Description: "The alarm's current nodeId from list_alarms; empty for an alarm with no nodeId",
		},
		approvalMessageParam: {
			Type:        "string",
			Description: "Shown to the user when they're asked to approve this call. Name the alarm, and give each changed field's old and new value.",
		},
	}
	for _, key := range alarmUpdateKeys {
		properties[key] = all[key]
	}

	return model.JSONSchema{
		Json: &model.ToolSchema{
			Type:       "object",
			Properties: properties,
			Required:   []string{"id", "currentName", "currentNodeId"},
		},
	}
}

func (t *UpdateAlarmTool) Execute(ctx context.Context, srv *server.Server, req *model.ToolRequest) (result *model.ToolResponse, err error) {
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

	refuse := func(problem *toolProblem) (*model.ToolResponse, error) {
		logAlarmRefused(logger, req, problem, "Onion AI alarm update refused")
		result.Result = alarmNotSaved(problem)
		return result, nil
	}

	raw, problem := decodeToolArgs(req.Params, t.GetSchema())
	if problem != nil {
		return refuse(problem)
	}
	delete(raw, approvalMessageParam)
	id, problem := takeStringArg(raw, "id")
	var currentName, currentNodeId string
	if problem == nil {
		currentName, problem = takeStringArg(raw, "currentName")
	}
	if problem == nil {
		currentNodeId, problem = takeStringArg(raw, "currentNodeId")
	}
	if problem == nil && (id == "" || strings.TrimSpace(currentName) == "") {
		problem = invalidParameter("", "", "id and currentName can't be empty")
	}
	if problem != nil {
		return refuse(problem)
	}

	stored, err := srv.Alarmstore.GetAlarm(ctx, id)
	if errors.Is(err, server.ErrAlarmNotFound) || errors.Is(err, server.ErrInvalidAlarmID) {
		return refuse(&toolProblem{Code: toolProblemNotFound, Field: "id", Value: id, Reason: "no alarm has this ID; use an ID from list_alarms"})
	}
	if err != nil {
		return nil, alarmStoreFailure(logger, err, id, "unable to read alarm before updating it")
	}

	// The approval card then names the alarm the server changes.
	if !strings.EqualFold(normalizeToolName(currentName), normalizeToolName(stored.Name)) {
		return refuse(&toolProblem{Code: toolProblemNotFound, Field: "currentName", Value: currentName, Reason: "the alarm with this ID has another name; call list_alarms again"})
	}
	if !strings.EqualFold(alarmScope(currentNodeId), alarmScope(stored.NodeID)) {
		return refuse(&toolProblem{Code: toolProblemNotFound, Field: "currentNodeId", Value: currentNodeId, Reason: "the alarm with this ID covers another node; call list_alarms again"})
	}

	alarm, problem := applyAlarmUpdate(stored, raw)
	if problem != nil {
		return refuse(problem)
	}

	// Echoed stored values aren't changes, so they can't block one.
	for key := range raw {
		if alarmFieldEqual(key, &alarm, stored) {
			delete(raw, key)
		}
	}
	if len(raw) == 0 {
		result.Result = &alarmWriteResult{Saved: true, Alarm: stored}
		return result, nil
	}
	// Decoded again without the echoes, so they keep their stored spelling.
	alarm, _ = applyAlarmUpdate(stored, raw)

	_, problem = prepareAlarmWrite(ctx, srv, &alarm, nil, raw)
	if problem != nil {
		return refuse(problem)
	}

	saved, err := srv.Alarmstore.UpdateAlarm(ctx, stored.ID, &alarm)
	if errors.Is(err, server.ErrAlarmNotFound) {
		return refuse(&toolProblem{Code: toolProblemNotFound, Field: "id", Value: id, Reason: "the alarm was deleted; call list_alarms again"})
	}
	if err != nil {
		return nil, alarmStoreFailure(logger, err, stored.ID, "unable to update alarm")
	}

	logger.WithFields(log.Fields{
		"alarmId":            saved.ID,
		"alarmName":          saved.Name,
		"alarmChangedFields": slices.Sorted(maps.Keys(raw)),
		"userId":             userId,
	}).Info("Alarm updated by Onion AI")

	result.Result = &alarmWriteResult{Saved: true, Changed: true, Alarm: saved}
	return result, nil
}

// takeStringArg removes a required string argument from raw.
func takeStringArg(raw map[string]json.RawMessage, key string) (string, *toolProblem) {
	value, found := raw[key]
	delete(raw, key)

	var s string
	if !found || json.Unmarshal(value, &s) != nil {
		return "", invalidParameter(key, "", "required, as a string")
	}
	return s, invisibleCharacterProblem(key, s)
}

// alarmScope returns the node an alarm's nodeId covers, empty for every node.
func alarmScope(nodeId string) string {
	nodeId = strings.TrimSpace(nodeId)
	if strings.EqualFold(nodeId, "all") {
		return ""
	}
	return nodeId
}

func applyAlarmUpdate(stored *model.Alarm, raw map[string]json.RawMessage) (model.Alarm, *toolProblem) {
	alarm := *stored
	alarm.Destinations = slices.Clone(stored.Destinations)
	alarm.Recipients = slices.Clone(stored.Recipients)
	return alarm, decodeAlarmFields(raw, &alarm)
}

// alarmFieldEqual compares values as they would be saved.
func alarmFieldEqual(key string, a *model.Alarm, b *model.Alarm) bool {
	switch key {
	case "enabled":
		return a.Enabled == b.Enabled
	case "threshold":
		return alarmThreshold(a) == alarmThreshold(b)
	case "durationSeconds":
		return a.DurationSeconds == b.DurationSeconds
	case "severity":
		return alarmSeverity(a.Severity) == alarmSeverity(b.Severity)
	case "clearedSeverity":
		return alarmSeverity(a.ClearedSeverity) == alarmSeverity(b.ClearedSeverity)
	case "destinations":
		// Order and duplicates don't matter, and nil and empty are equal.
		return slices.Equal(alarmDestinationSet(a.Destinations), alarmDestinationSet(b.Destinations))
	case "note":
		return a.Note == b.Note
	}
	return false
}

func alarmThreshold(alarm *model.Alarm) string {
	return strings.TrimSpace(postgresmetrics.NormalizeAlarmThreshold(alarm.Metric, alarm.Threshold))
}

func alarmSeverity(severity string) string {
	return strings.ToLower(strings.TrimSpace(severity))
}

func alarmDestinationSet(destinations []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(destinations)))
}
