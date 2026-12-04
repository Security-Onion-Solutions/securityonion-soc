// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package assistant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/execpool"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/server/modules/assistant/database"

	"github.com/apex/log"
)

func init() {
	k := &AlertTriageKind{}
	knownAutomationKinds[k.GetName()] = k
}

const (
	alertTriageKindName        = "alert_triage"
	alertTriageDefaultGroupCap = 25
)

var (
	ErrAlertTriageStoreUnsupported = errors.New("ERROR_ALERT_TRIAGE_STORE_UNSUPPORTED")
	// The session ended without a report: truncated, or nothing in its final text.
	ErrAlertTriageNoReport      = errors.New("ERROR_ALERT_TRIAGE_NO_REPORT")
	ErrAlertTriageAlertNotFound = errors.New("ERROR_ALERT_TRIAGE_ALERT_NOT_FOUND")

	// Params the UI can't check itself get their own code, so the admin knows which to fix.
	ErrAlertTriageFilterInvalid  error = &alertTriageParamError{"ERROR_AUTOMATION_FILTER_INVALID"}
	ErrAlertTriageGroupByInvalid error = &alertTriageParamError{"ERROR_AUTOMATION_GROUPBY_INVALID"}
	ErrAlertTriageFloorInvalid   error = &alertTriageParamError{"ERROR_AUTOMATION_FLOOR_INVALID"}
)

// alertTriageParamError is an invalid param that is still an ErrInvalidAutomationParams.
type alertTriageParamError struct{ code string }

func (e *alertTriageParamError) Error() string { return e.code }
func (e *alertTriageParamError) Unwrap() error { return ErrInvalidAutomationParams }

// AlertTriageKind groups unprocessed alerts, investigates the latest alert of each group in a
// headless session, and records that session on every alert in the group.
type AlertTriageKind struct{}

// alertTriageParams is what GetParamSchema describes, as stored.
type alertTriageParams struct {
	Filter           string   `json:"filter"`
	GroupBy          []string `json:"groupBy"`
	MaxGroupsPerScan int      `json:"maxGroupsPerScan"`
	MaxFailures      int      `json:"maxFailures"`
	Floor            string   `json:"floor"`

	floor time.Time
}

// alertTriagePayload is what a work item carries: enough to select its alerts again and to
// fetch the one alert the agent is handed.
type alertTriagePayload struct {
	GroupFilter          string    `json:"groupFilter"`
	Floor                time.Time `json:"floor"`
	Ceiling              time.Time `json:"ceiling"`
	LatestAlertId        string    `json:"latestAlertId"`
	LatestAlertTimestamp string    `json:"latestAlertTimestamp"`
	Count                int       `json:"count"`
}

// alertTriageResult is what a work item carries from its session to its update.
type alertTriageResult struct {
	SessionId  string `json:"sessionId"`
	Assessment int    `json:"assessment,omitempty"`
}

func (k *AlertTriageKind) GetName() string        { return alertTriageKindName }
func (k *AlertTriageKind) GetDisplayName() string { return "Alert Triage" }
func (k *AlertTriageKind) GetDescription() string {
	return "Groups unprocessed alerts, has an agent investigate the latest alert of each group, and records the agent's report on every alert in the group."
}

func (k *AlertTriageKind) GetParamSchema() model.JSONSchema {
	return model.JSONSchema{
		Json: &model.ToolSchema{
			Type: "object",
			Properties: map[string]model.ToolSchemaProperty{
				"filter": {
					Type:        "string",
					Description: "OQL search narrowing which alerts are triaged; blank means every alert",
				},
				"groupBy": {
					Type:        "array",
					Description: "Alert field names whose values define a group, such as rule.name and source.ip; one investigation per group. An alert missing one of these fields is investigated on its own. Append * to a field to group alerts missing it together instead; this only works for keyword fields",
				},
				"maxGroupsPerScan": {
					Type:        "integer",
					Description: "Groups investigated per scan; the rest wait for a later scan",
					Default:     alertTriageDefaultGroupCap,
				},
				"maxFailures": {
					Type:        "integer",
					Description: "Failed runs before a group is given up",
					Default:     model.DefaultAlertTriageMaxFailures,
				},
				"floor": {
					Type:        "string",
					Description: "Date and time in UTC, such as 2026-10-01T00:00:00Z; alerts before it are never triaged. Blank means the automationSettings.alertTriageEpoch setting, and it is never earlier than that",
				},
			},
			Required: []string{"groupBy"},
		},
	}
}

func (k *AlertTriageKind) ValidateParams(raw json.RawMessage) error {
	_, err := parseAlertTriageParams(raw)

	return err
}

// parseAlertTriageParams decodes and defaults the params. Strict on purpose: a misspelled
// field must not silently widen the scan.
func parseAlertTriageParams(raw json.RawMessage) (*alertTriageParams, error) {
	params := &alertTriageParams{}

	if len(bytes.TrimSpace(raw)) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()

		if err := decoder.Decode(params); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAutomationParams, err)
		}
	}

	if len(params.GroupBy) == 0 {
		return nil, fmt.Errorf("%w: groupBy requires at least one field", ErrAlertTriageGroupByInvalid)
	}

	for i, field := range params.GroupBy {
		field = strings.TrimSpace(field)

		if field == "" || strings.ContainsAny(field, " \t\r\n|\"'") || strings.HasPrefix(field, "-") || strings.Trim(field, "*") == "" {
			return nil, fmt.Errorf("%w: groupBy field %q is not a field name", ErrAlertTriageGroupByInvalid, field)
		}

		params.GroupBy[i] = field
	}

	if err := model.NewQuery().Parse("tags:alert | groupby " + strings.Join(params.GroupBy, " ")); err != nil {
		return nil, fmt.Errorf("%w: groupBy: %v", ErrAlertTriageGroupByInvalid, err)
	}

	params.Filter = strings.TrimSpace(params.Filter)
	if params.Filter != "" {
		if err := model.ValidateAlertTriageSearch(params.Filter); err != nil {
			return nil, fmt.Errorf("%w: filter: %v", ErrAlertTriageFilterInvalid, err)
		}
	}

	switch {
	case params.MaxGroupsPerScan < 0:
		return nil, fmt.Errorf("%w: maxGroupsPerScan must not be negative", ErrInvalidAutomationParams)
	case params.MaxGroupsPerScan == 0:
		params.MaxGroupsPerScan = alertTriageDefaultGroupCap
	}

	switch {
	case params.MaxFailures < 0:
		return nil, fmt.Errorf("%w: maxFailures must not be negative", ErrInvalidAutomationParams)
	case params.MaxFailures == 0:
		params.MaxFailures = model.DefaultAlertTriageMaxFailures
	}

	params.Floor = strings.TrimSpace(params.Floor)
	if params.Floor != "" {
		floor, err := time.Parse(time.RFC3339, params.Floor)
		if err != nil {
			return nil, fmt.Errorf("%w: floor must be a date and time such as 2026-10-01T00:00:00Z: %v", ErrAlertTriageFloorInvalid, err)
		}

		params.floor = floor
	}

	return params, nil
}

// alertTriageFloor is the param clamped to the epoch; a blank param is the epoch itself.
func alertTriageFloor(params *alertTriageParams, epoch time.Time) time.Time {
	if params.floor.Before(epoch) {
		return epoch
	}

	return params.floor
}

// alertTriageMetricName is the aggregation carrying the full compound key; the converter names
// one per groupby level and drops the missing-bucket marker from each field.
func alertTriageMetricName(fields []string) string {
	trimmed := make([]string, 0, len(fields))
	for _, field := range fields {
		trimmed = append(trimmed, strings.TrimSuffix(field, "*"))
	}

	return "groupby_0|" + strings.Join(trimmed, "|")
}

// alertTriageRun is one Execute: the parsed definition and what the scan learned.
type alertTriageRun struct {
	run     *AutomationRun
	params  *alertTriageParams
	updater server.AlertTriageUpdater
	// Every unprocessed alert in scope, before grouping; the scan and each group lookup start here.
	base    string
	floor   time.Time
	ceiling time.Time
	// Groups with an item still open, keyed by their terms, which the scan must not enqueue again.
	open    map[string]struct{}
	handles []*execpool.Handle
}

type alertTriageGroup struct {
	terms string
	count int
}

func (k *AlertTriageKind) Execute(ctx context.Context, run *AutomationRun) error {
	params, err := parseAlertTriageParams(run.Task.Params)
	if err != nil {
		return err
	}

	updater, ok := run.Srv.Assistantstore.(server.AlertTriageUpdater)
	if !ok {
		return ErrAlertTriageStoreUnsupported
	}

	base, err := model.BuildAlertTriageUnprocessedQuery(updater.AlertTriageSchemaPrefix(), params.Filter, params.MaxFailures)
	if err != nil {
		return err
	}

	r := &alertTriageRun{
		run:     run,
		params:  params,
		updater: updater,
		base:    base,
		floor:   alertTriageFloor(params, run.AlertTriageEpoch),
		// Second precision, so the bounds stored on the items are exactly the bounds queried.
		ceiling: time.Now().UTC().Truncate(time.Second),
		open:    map[string]struct{}{},
	}

	var errs []error

	if ctx.Err() == nil {
		r.reclaim(ctx)
		errs = append(errs, r.scan(ctx))
	}

	if ctx.Err() == nil {
		errs = append(errs, r.claim(ctx))
	}

	errs = append(errs, run.Await(r.handles))

	if ctx.Err() != nil {
		return context.Cause(ctx)
	}

	return errors.Join(errs...)
}

// reclaim settles what a previous run left open and marks the rest open so the scan skips them.
func (r *alertTriageRun) reclaim(ctx context.Context) {
	logger := log.FromContext(ctx)

	for _, item := range r.run.OpenItems {
		// Any cancel, not only shutdown: a Stop must not replay the rest, and charge the stopped
		// run for their failures. An apply already started keeps its detached write.
		if ctx.Err() != nil {
			return
		}

		switch item.State {
		case model.AutomationWorkItemPending:
			if len(item.FailedRunIds) >= r.params.MaxFailures && r.giveUp(ctx, item) {
				continue
			}
		case model.AutomationWorkItemApplying:
			err := r.apply(ctx, item)
			if err == nil {
				continue
			}

			logger.WithError(err).WithField("workItemId", item.Id).Warn("unable to record an alert triage result; retrying next run")
		case model.AutomationWorkItemRunning:
			logger.WithField("workItemId", item.Id).Warn("alert triage item is still running; leaving its group open")
		}

		r.open[item.GroupKey] = struct{}{}
	}
}

// claim claims and submits pending items, oldest first, until none is claimable or the pool is
// full. An item this run fails is never claimed again by it, so the loop ends.
func (r *alertTriageRun) claim(ctx context.Context) error {
	var errs []error

	for ctx.Err() == nil {
		item, handle, err := r.run.ClaimAndSubmit(ctx, r.run.Task.Agent, r.params.MaxFailures, r.workItem)
		if item == nil {
			if err != nil {
				errs = append(errs, err)
			}

			break
		}

		if errors.Is(err, execpool.ErrDuplicate) {
			continue
		}

		if err != nil {
			// The pool has no room; the rest wait for the next run.
			errs = append(errs, err)

			break
		}

		r.handles = append(r.handles, handle)
	}

	return errors.Join(errs...)
}

// scan finds the unprocessed groups, the latest alert of each, and enqueues one item per group.
// Dispatch is left to claim.
func (r *alertTriageRun) scan(ctx context.Context) error {
	groups, err := r.groups(ctx)
	if err != nil {
		return err
	}

	// A failed search for ungrouped alerts leaves them for a later scan; the groups still go ahead.
	ungrouped, ungroupedErr := r.ungrouped(ctx)
	groups = append(groups, ungrouped...)
	if len(groups) == 0 {
		return ungroupedErr
	}

	items, err := r.latestAlerts(ctx, groups)
	if err != nil || len(items) == 0 {
		return errors.Join(ungroupedErr, err)
	}

	inserted, err := r.run.Store.EnsureAutomationWorkItems(ctx, r.run.RunId, items)
	if err != nil {
		return errors.Join(ungroupedErr, err)
	}

	log.FromContext(ctx).WithFields(log.Fields{
		"groupCount":     len(groups),
		"ungroupedCount": len(ungrouped),
		"enqueuedCount":  len(inserted),
	}).Info("alert triage scan finished")

	return ungroupedErr
}

func (r *alertTriageRun) dateRange() string {
	return model.AlertTriageDateRange(r.floor, r.ceiling)
}

// groups runs the groupby and rebuilds each bucket's terms, skipping groups already open and
// stopping at the per-scan cap.
func (r *alertTriageRun) groups(ctx context.Context) ([]alertTriageGroup, error) {
	logger := log.FromContext(ctx)

	// Open groups still come back from the aggregation, so ask for enough buckets to see past them.
	limit := r.params.MaxGroupsPerScan + len(r.open)

	criteria := model.NewEventSearchCriteria()
	if err := criteria.Populate(r.base+" | groupby "+strings.Join(r.params.GroupBy, " "), r.dateRange(), time.RFC3339, "", strconv.Itoa(limit), "0"); err != nil {
		return nil, err
	}

	results, err := r.run.Srv.Eventstore.Search(ctx, criteria)
	if err != nil {
		return nil, err
	}

	if len(results.Errors) > 0 {
		return nil, fmt.Errorf("alert triage scan failed: %s", strings.Join(results.Errors, "; "))
	}

	groups := make([]alertTriageGroup, 0)

	for _, metric := range results.Metrics[alertTriageMetricName(r.params.GroupBy)] {
		if len(groups) == r.params.MaxGroupsPerScan {
			break
		}

		terms, err := model.BuildAlertTriageGroupTerms(r.params.GroupBy, metric.Keys)
		if err != nil {
			logger.WithError(err).Warn("skipping an alert group whose key cannot be rebuilt")

			continue
		}

		if _, isOpen := r.open[terms]; isOpen {
			continue
		}

		groups = append(groups, alertTriageGroup{terms: terms, count: int(metric.Value)})
	}

	return groups, nil
}

// ungrouped makes a group of each unprocessed alert missing a field the groupby needs, since the
// groupby has no bucket for it and would otherwise never triage it. They are not deduplicated;
// the newest come first, up to the same per-scan cap as the groups.
func (r *alertTriageRun) ungrouped(ctx context.Context) ([]alertTriageGroup, error) {
	logger := log.FromContext(ctx)

	// A field ending in * groups its missing values itself, so it never leaves an alert ungrouped.
	required := model.NewSearchSegmentEmpty()
	for _, field := range r.params.GroupBy {
		if strings.HasSuffix(field, "*") {
			continue
		}

		if err := required.AddFilter(field, "__missing__", false, false, false); err != nil {
			return nil, fmt.Errorf("alert triage cannot require groupBy field %q for ungrouped alerts: %w", field, err)
		}
	}

	if required.String() == "" {
		return nil, nil
	}

	// Open alerts still come back from the search, so ask for enough to see past them.
	limit := r.params.MaxGroupsPerScan + len(r.open)

	criteria := model.NewEventSearchCriteria()
	if err := criteria.Populate(r.base+" AND NOT ("+required.String()+")", r.dateRange(), time.RFC3339, "", "0", strconv.Itoa(limit)); err != nil {
		return nil, err
	}

	criteria.SortFields = []*model.SortCriteria{{Field: "@timestamp", Order: "desc"}}

	results, err := r.run.Srv.Eventstore.Search(ctx, criteria)
	if err != nil {
		return nil, err
	}

	if len(results.Errors) > 0 {
		return nil, fmt.Errorf("alert triage search for ungrouped alerts failed: %s", strings.Join(results.Errors, "; "))
	}

	groups := make([]alertTriageGroup, 0)

	for _, alert := range results.Events {
		segment := model.NewSearchSegmentEmpty()
		if err := segment.AddFilter("_id", alert.Id, false, true, false); err != nil {
			logger.WithError(err).WithField("alertId", alert.Id).Warn("skipping an ungrouped alert whose id cannot be searched")

			continue
		}

		terms := segment.String()
		if _, isOpen := r.open[terms]; isOpen {
			continue
		}

		if len(groups) == r.params.MaxGroupsPerScan {
			logger.WithField("alertTriageMaxGroupsPerScan", r.params.MaxGroupsPerScan).Warn("alert triage reached the per-scan cap for ungrouped alerts; the rest wait for a later scan")

			break
		}

		groups = append(groups, alertTriageGroup{terms: terms, count: 1})
	}

	return groups, nil
}

// latestAlerts fetches the newest unprocessed alert of every group in one request and builds
// the items to enqueue. A group whose search failed or came back empty is left for a later scan.
func (r *alertTriageRun) latestAlerts(ctx context.Context, groups []alertTriageGroup) ([]*model.AutomationWorkItem, error) {
	logger := log.FromContext(ctx)

	filters := make([]string, 0, len(groups))
	criterias := make([]*model.EventMSearchCriteria, 0, len(groups))

	for _, group := range groups {
		filter := r.base + " AND " + group.terms
		filters = append(filters, filter)

		criteria, err := latestAlertCriteria(filter, r.dateRange())
		if err != nil {
			return nil, err
		}

		criterias = append(criterias, &model.EventMSearchCriteria{EventSearchCriteria: *criteria})
	}

	results, err := r.run.Srv.Eventstore.MSearch(ctx, criterias)

	answered := 0
	if results != nil {
		answered = len(results.Responses)
	}

	if answered != len(groups) {
		if err == nil {
			err = fmt.Errorf("alert triage latest-alert search answered %d of %d groups", answered, len(groups))
		}

		return nil, err
	}

	if err != nil {
		logger.WithError(err).Warn("some alert groups could not be searched; leaving them for a later scan")
	}

	items := make([]*model.AutomationWorkItem, 0, len(groups))

	for i, response := range results.Responses {
		if len(response.Errors) > 0 || len(response.Events) == 0 {
			continue
		}

		alert := response.Events[0]

		payload, err := json.Marshal(alertTriagePayload{
			GroupFilter:          filters[i],
			Floor:                r.floor,
			Ceiling:              r.ceiling,
			LatestAlertId:        alert.Id,
			LatestAlertTimestamp: alert.Timestamp,
			Count:                groups[i].count,
		})
		if err != nil {
			return nil, err
		}

		items = append(items, &model.AutomationWorkItem{
			AutomationId: r.run.Task.Id,
			GroupKey:     groups[i].terms,
			Payload:      payload,
		})
	}

	return items, nil
}

func latestAlertCriteria(filter, dateRange string) (*model.EventSearchCriteria, error) {
	criteria := model.NewEventSearchCriteria()
	if err := criteria.Populate(filter, dateRange, time.RFC3339, "", "0", "1"); err != nil {
		return nil, err
	}

	criteria.SortFields = []*model.SortCriteria{{Field: "@timestamp", Order: "desc"}}

	return criteria, nil
}

// workItem is the job for one claimed group: a session investigates its latest alert, and the
// outcome is recorded on the item and its alerts.
func (r *alertTriageRun) workItem(ctx context.Context, item *model.AutomationWorkItem) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}

	logger := log.FromContext(ctx).WithField("workItemId", item.Id)

	payload, err := decodeAlertTriagePayload(item)
	if err != nil {
		// No retry can read it, and the next scan re-derives the group with a fresh payload.
		logger.WithError(err).Error("alert triage item cannot be worked; failing it")

		return r.drop(ctx, item, err)
	}

	alert, repinned, err := r.latestAlert(ctx, payload)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}

	// A retry would find the group just as empty.
	if errors.Is(err, ErrAlertTriageAlertNotFound) {
		logger.Info("alert triage group has no alerts left to triage; dropping it")

		return r.drop(ctx, item, err)
	}

	if err != nil {
		return r.fail(ctx, item, payload, "", err)
	}

	if repinned {
		if err := r.repin(ctx, item, payload, alert); err != nil {
			return err
		}
	}

	fields, _ := r.run.Srv.AssistantManager.FilterEvents([]*model.EventRecord{alert})[0]["payload"].(map[string]any)

	result, err := r.run.RunAgentSession(ctx, item.Id, &model.AgentSessionRequest{
		Objective: alertTriageObjective(fields, alert.Id, payload.Count, payload.GroupFilter, r.run.RunId),
		Agent:     r.run.Task.Agent,
		// Temporary: remove once deterministic automation actions send triage notifications.
		Type:     alertTriageKindName,
		EntityId: alert.Id,
	})

	if shuttingDown(ctx) {
		return context.Cause(ctx)
	}

	sessionId := ""
	if result != nil {
		sessionId = result.SessionId
	}

	if err == nil && (result == nil || result.Truncated || strings.TrimSpace(result.FinalText) == "") {
		err = ErrAlertTriageNoReport
	}

	// A session that could not be linked to the item never started, and fails with no session.
	if err != nil {
		// Interrupted rather than defeated; the params sweep has already settled the item.
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}

		return r.fail(ctx, item, payload, sessionId, err)
	}

	assessment, recognized := alertTriageAssessment(result.ToolUses)
	if !recognized {
		log.FromContext(ctx).WithFields(log.Fields{
			"workItemId":           item.Id,
			"alertTriageSessionId": sessionId,
		}).Warn("alert triage session recorded no assessment; recording it as needing review")
	}

	return r.record(ctx, item, payload, alertTriageResult{
		SessionId:  sessionId,
		Assessment: assessment,
	})
}

func decodeAlertTriagePayload(item *model.AutomationWorkItem) (*alertTriagePayload, error) {
	payload := &alertTriagePayload{}
	if err := json.Unmarshal(item.Payload, payload); err != nil {
		return nil, fmt.Errorf("alert triage item has an unreadable payload: %w", err)
	}

	return payload, nil
}

// latestAlert is the alert the payload pinned, which the run history shows, or once that is gone
// the group's newest unprocessed alert, found the way the scan found the pinned one. The second
// return reports the fallback.
func (r *alertTriageRun) latestAlert(ctx context.Context, payload *alertTriagePayload) (*model.EventRecord, bool, error) {
	if payload.LatestAlertId != "" {
		// A zero time widens the lookup to all time.
		ts, _ := time.Parse(time.RFC3339, payload.LatestAlertTimestamp)

		alert, err := server.FindEventBySocId(ctx, r.run.Srv.Eventstore, payload.LatestAlertId, ts)
		if err != nil || alert != nil {
			return alert, false, err
		}
	}

	criteria, err := latestAlertCriteria(payload.GroupFilter, model.AlertTriageDateRange(payload.Floor, payload.Ceiling))
	if err != nil {
		return nil, false, err
	}

	results, err := r.run.Srv.Eventstore.Search(ctx, criteria)
	if err != nil {
		return nil, false, err
	}

	if len(results.Errors) > 0 {
		return nil, false, fmt.Errorf("alert triage latest-alert search failed: %s", strings.Join(results.Errors, "; "))
	}

	if len(results.Events) == 0 {
		return nil, false, ErrAlertTriageAlertNotFound
	}

	alert := results.Events[0]

	if payload.LatestAlertId != "" {
		log.FromContext(ctx).WithFields(log.Fields{
			"pinnedAlertId": payload.LatestAlertId,
			"alertId":       alert.Id,
		}).Info("pinned alert is gone; investigating the group's newest instead")
	}

	return alert, true, nil
}

// repin records on the item the alert its session is about to investigate, so the item and the
// work done agree.
func (r *alertTriageRun) repin(ctx context.Context, item *model.AutomationWorkItem, payload *alertTriagePayload, alert *model.EventRecord) error {
	payload.LatestAlertId = alert.Id
	payload.LatestAlertTimestamp = alert.Timestamp

	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	err = r.run.Store.UpdateAutomationWorkItemPayload(ctx, item.Id, encoded)
	if errors.Is(err, database.ErrAutomationWorkItemNotFound) {
		return r.gone(ctx, item)
	}

	// Left running, for the next run to recover as interrupted.
	if err != nil {
		return err
	}

	item.Payload = encoded

	return nil
}

// record checkpoints the session on the item, then updates its alerts from the checkpoint.
func (r *alertTriageRun) record(ctx context.Context, item *model.AutomationWorkItem, payload *alertTriagePayload, outcome alertTriageResult) error {
	result, err := json.Marshal(outcome)
	if err != nil {
		return err
	}

	writeCtx, done := automationWriteContext(ctx)
	err = r.run.Store.MarkAutomationWorkItemApplying(writeCtx, item.Id, result)
	done()

	if errors.Is(err, database.ErrAutomationWorkItemNotFound) {
		return r.gone(ctx, item)
	}

	// Left running, for the next run to recover as interrupted.
	if err != nil {
		return err
	}

	item.State = model.AutomationWorkItemApplying
	item.Result = result

	return r.finish(ctx, item, payload, &outcome)
}

// apply replays the checkpoint a previous run left on an item.
func (r *alertTriageRun) apply(ctx context.Context, item *model.AutomationWorkItem) error {
	payload, result, err := decodeAlertTriageCheckpoint(item)
	if err != nil {
		log.FromContext(ctx).WithError(err).WithField("workItemId", item.Id).Error("alert triage item cannot be applied; failing it")

		return r.drop(ctx, item, err)
	}

	return r.finish(ctx, item, payload, result)
}

// drop ends an item with nothing to record on its alerts; the next scan re-derives its group.
func (r *alertTriageRun) drop(ctx context.Context, item *model.AutomationWorkItem, cause error) error {
	if shuttingDown(ctx) {
		return context.Cause(ctx)
	}

	writeCtx, done := automationWriteContext(ctx)
	defer done()

	err := r.run.Store.FailAutomationWorkItem(writeCtx, item.Id, cause.Error())
	if errors.Is(err, database.ErrAutomationWorkItemNotFound) {
		return r.gone(ctx, item)
	}

	return err
}

// finish records a checkpointed session on the group's alerts and completes the item. The update
// is idempotent, so a replay is safe.
func (r *alertTriageRun) finish(ctx context.Context, item *model.AutomationWorkItem, payload *alertTriagePayload, outcome *alertTriageResult) error {
	if shuttingDown(ctx) {
		return context.Cause(ctx)
	}

	writeCtx, done := automationWriteContext(ctx)
	defer done()

	runId := item.RunId
	if runId == "" {
		runId = r.run.RunId
	}

	_, err := r.updater.AlertTriageUpdate(writeCtx, &model.AlertTriageUpdate{
		Query:      payload.GroupFilter,
		Floor:      payload.Floor,
		Ceiling:    payload.Ceiling,
		Count:      payload.Count,
		RunId:      runId,
		SessionId:  outcome.SessionId,
		Assessment: outcome.Assessment,
	})
	if err != nil {
		failed := item

		// Charged to this run with the checkpoint kept, so only the update replays. An item out
		// of retries is charged nothing more; it waits only for its alerts to take its failures.
		if len(item.FailedRunIds) < r.params.MaxFailures {
			var failErr error

			failed, failErr = r.run.Store.FailAutomationWorkItemApply(writeCtx, item.Id, r.run.RunId, err.Error())
			if errors.Is(failErr, database.ErrAutomationWorkItemNotFound) {
				return r.gone(ctx, item)
			}

			if failErr != nil {
				return errors.Join(err, failErr)
			}
		}

		// The session produced the report; only the write failed.
		ended, recordErr := r.recordFailure(writeCtx, failed, payload, "", err)
		if ended {
			return nil
		}

		// The item is still open, so its group stays held.
		return errors.Join(err, recordErr)
	}

	err = r.run.Store.CompleteAutomationWorkItem(writeCtx, item.Id)
	if errors.Is(err, database.ErrAutomationWorkItemNotFound) {
		return r.gone(ctx, item)
	}

	return err
}

func decodeAlertTriageCheckpoint(item *model.AutomationWorkItem) (*alertTriagePayload, *alertTriageResult, error) {
	payload, err := decodeAlertTriagePayload(item)
	if err != nil {
		return nil, nil, err
	}

	result := &alertTriageResult{}
	if err := json.Unmarshal(item.Result, result); err != nil {
		return nil, nil, fmt.Errorf("alert triage item has an unreadable result: %w", err)
	}

	if result.SessionId == "" {
		return nil, nil, errors.New("alert triage item has no session to record")
	}

	if !model.IsValidAlertTriageAssessment(result.Assessment) {
		return nil, nil, fmt.Errorf("alert triage item has an invalid assessment %d", result.Assessment)
	}

	return payload, result, nil
}

// gone handles a held item the store no longer has: routine after a params change, which sweeps
// the run's pending and running work, and a defect otherwise. A stopped run is excused too: a
// params save after the Stop sweeps that run's items the same way.
func (r *alertTriageRun) gone(ctx context.Context, item *model.AutomationWorkItem) error {
	logger := log.FromContext(ctx).WithField("workItemId", item.Id)

	if deliberateAutomationCancel(ctx) {
		logger.Info("alert triage item was swept after its run was cancelled; nothing recorded")

		return nil
	}

	logger.Error("alert triage item vanished while held")

	return fmt.Errorf("%w: work item %s vanished while held", database.ErrAutomationWorkItemNotFound, item.Id)
}

// fail records that this run failed the item, on the item and on its alerts, and gives the item
// up once it is out of retries. The alerts are updated first, so a given-up group never comes
// back from the scan.
func (r *alertTriageRun) fail(ctx context.Context, item *model.AutomationWorkItem, payload *alertTriagePayload, sessionId string, cause error) error {
	failed, err := r.run.Store.FailAutomationWorkItemRun(ctx, item.Id, cause.Error())
	if errors.Is(err, database.ErrAutomationWorkItemNotFound) {
		return r.gone(ctx, item)
	}

	if err != nil {
		return err
	}

	_, err = r.recordFailure(ctx, failed, payload, sessionId, cause)

	return err
}

// recordFailure puts a failure the store already holds on the item's alerts, and gives the item
// up once it is out of retries, reporting whether it did.
func (r *alertTriageRun) recordFailure(ctx context.Context, failed *model.AutomationWorkItem, payload *alertTriagePayload, sessionId string, cause error) (bool, error) {
	log.FromContext(ctx).WithError(cause).WithFields(log.Fields{
		"workItemId":      failed.Id,
		"runsFailedCount": len(failed.FailedRunIds),
		"maxFailures":     r.params.MaxFailures,
	}).Warn("alert triage item failed")

	if err := r.updateFailedAlerts(ctx, payload, failed.FailedRunIds, sessionId); err != nil {
		return false, err
	}

	if len(failed.FailedRunIds) < r.params.MaxFailures {
		return false, nil
	}

	if err := r.end(ctx, failed); err != nil {
		return false, err
	}

	return true, nil
}

// giveUp ends a pending item that is out of retries, reporting whether it did. One whose alerts
// cannot be updated stays pending, unclaimable, for the next run to try again.
func (r *alertTriageRun) giveUp(ctx context.Context, item *model.AutomationWorkItem) bool {
	logger := log.FromContext(ctx).WithField("workItemId", item.Id)

	payload, err := decodeAlertTriagePayload(item)
	if err != nil {
		// Its alerts cannot be found, so there is nothing to record and nothing to hold the item for.
		logger.WithError(err).Error("alert triage item has an unreadable payload")
	} else if err := r.updateFailedAlerts(ctx, payload, item.FailedRunIds, ""); err != nil {
		logger.WithError(err).Warn("unable to record failures on an alert triage group; retrying next run")

		return false
	}

	if err := r.end(ctx, item); err != nil {
		logger.WithError(err).Warn("unable to give up an alert triage item; retrying next run")

		return false
	}

	return true
}

func (r *alertTriageRun) end(ctx context.Context, item *model.AutomationWorkItem) error {
	err := r.run.Store.FailAutomationWorkItem(ctx, item.Id, item.Error)
	if errors.Is(err, database.ErrAutomationWorkItemNotFound) {
		return nil
	}

	if err == nil {
		log.FromContext(ctx).WithFields(log.Fields{
			"workItemId":      item.Id,
			"runsFailedCount": len(item.FailedRunIds),
			"maxFailures":     r.params.MaxFailures,
		}).Warn("alert triage item is out of retries; giving up its group")
	}

	return err
}

// updateFailedAlerts records every run that failed the item on each of the group's alerts.
func (r *alertTriageRun) updateFailedAlerts(ctx context.Context, payload *alertTriagePayload, failedRunIds []string, sessionId string) error {
	_, err := r.updater.AlertTriageUpdate(ctx, &model.AlertTriageUpdate{
		Query:        payload.GroupFilter,
		Floor:        payload.Floor,
		Ceiling:      payload.Ceiling,
		Count:        payload.Count,
		RunId:        r.run.RunId,
		SessionId:    sessionId,
		Failed:       true,
		FailedRunIds: failedRunIds,
	})

	return err
}

// alertTriageObjective opens the session: one alert standing for its group. The agent's prompt
// sets the investigation and the report it ends with.
func alertTriageObjective(alert map[string]any, alertId string, count int, groupFilter string, runId string) string {
	fields, err := json.MarshalIndent(alert, "", "  ")
	if err != nil {
		fields = []byte(fmt.Sprintf("%v", alert))
	}

	return fmt.Sprintf(`Triage the alert below. It is the most recent of %d unprocessed alerts matching:
%s

SOC Alert ID: %s
Run ID: %s

Alert:
%s`, count, groupFilter, alertId, runId, fields)
}

// alertTriageAssessment is the last valid record_assessment call the triage session made, so a
// revised assessment wins. A session without one still records, as needing review, and reports
// that it found none.
func alertTriageAssessment(toolUses []model.ContentBlock) (int, bool) {
	for i := len(toolUses) - 1; i >= 0; i-- {
		if toolUses[i].Name != recordAssessmentToolName {
			continue
		}

		args, err := parseRecordAssessmentArgs(toolUses[i].Input)
		if err == nil {
			return args.Assessment, true
		}
	}

	return model.AlertTriageAssessmentNeedsReview, false
}
