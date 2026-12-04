// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/security-onion-solutions/securityonion-soc/model"
)

// ErrToolTurnBusy is returned when a tool request can't acquire its session's turn
// lock because another tool turn for that session is already running. The handler
// maps it to 409 Conflict so the client can retry, rather than blocking the request.
var ErrToolTurnBusy = errors.New("ERROR_TOOL_TURN_BUSY")

// ErrAgentBusy is returned when a chat turn's agent is at its maxConcurrentInstances.
// The handler maps it to 409 Conflict so the client can try again later.
var ErrAgentBusy = errors.New("ERROR_AGENT_BUSY")

// ErrToolUseNotFound is returned when a tool request names a toolUseId with no
// matching assistant tool_use in the session (or the session itself can't be
// found). The handler maps it to 404 Not Found.
var ErrToolUseNotFound = errors.New("ERROR_TOOL_USE_NOT_FOUND")

// ErrSessionNotFound is returned when a session lookup by id finds nothing the
// caller may read. The handler maps it to 404 Not Found.
var ErrSessionNotFound = errors.New("ERROR_SESSION_NOT_FOUND")

// ErrSessionAccessDenied means the session exists but the caller may not access it (403).
var ErrSessionAccessDenied = errors.New("ERROR_SESSION_ACCESS_DENIED")

// ErrSessionNotRoot is returned when an operation that only applies to a root
// session targets a delegation sub-session. The handler maps it to 400.
var ErrSessionNotRoot = errors.New("ERROR_SESSION_NOT_ROOT")

// ErrSessionNotOnAlert means the target alert does not reference the cloned session (400).
var ErrSessionNotOnAlert = errors.New("ERROR_SESSION_NOT_ON_ALERT")

// ErrSessionTagReserved means the tag is in model.ReservedSessionTags (400).
var ErrSessionTagReserved = errors.New("ERROR_SESSION_TAG_RESERVED")

// ErrSessionTagActionInvalid means the tag update action is neither add nor remove (400).
var ErrSessionTagActionInvalid = errors.New("ERROR_SESSION_TAG_ACTION_INVALID")

// ErrSessionTagInvalid means the tag is blank (400).
var ErrSessionTagInvalid = errors.New("ERROR_SESSION_TAG_INVALID")

// ErrSessionAutomationTags means the session is an automation transcript, whose tags are read-only (409).
var ErrSessionAutomationTags = errors.New("ERROR_SESSION_AUTOMATION_TAGS")

// ErrSessionTagExists means the session already has the tag being added (409).
var ErrSessionTagExists = errors.New("ERROR_SESSION_TAG_EXISTS")

// ErrSessionTagMissing means the session does not have the tag being removed (409).
var ErrSessionTagMissing = errors.New("ERROR_SESSION_TAG_MISSING")

// ErrSessionAttachedToCases means the session can't be unshared while cases reference it (409).
var ErrSessionAttachedToCases = errors.New("ERROR_SESSION_ATTACHED_TO_CASES")

// ErrInvalidAutomationParams means an automation request has an invalid param (400); wrap it to
// name the field in the server log, since the client gets only the leading code.
var ErrInvalidAutomationParams = errors.New("ERROR_AUTOMATION_PARAMS_INVALID")

// ErrToolAlreadyResolved is returned when the targeted tool_use already has a
// tool_result in the session's history, so approving or rejecting it again must
// not re-execute the tool or duplicate the result. The handler maps it to 400.
var ErrToolAlreadyResolved = errors.New("ERROR_TOOL_ALREADY_RESOLVED")

// ErrToolRequestMismatch is returned when the targeted tool_use exists but the
// request does not describe it: the tool name or params differ from what the
// assistant asked to run. The handler maps it to 400.
var ErrToolRequestMismatch = errors.New("ERROR_TOOL_REQUEST_MISMATCH")

type AssistantManager interface {
	Send(ctx context.Context, aiModel string, messages []*model.Message, opts ...model.ChatOpt) ([]*model.Message, error)
	SendStream(ctx context.Context, aiModel string, messages []*model.Message, opts ...model.ChatOpt) (*http.Response, *model.AuxMessageData, error)
	AcquireTurnSlot(ctx context.Context, sessionId string, selector string) (release func(), err error)
	ChatInSession(ctx context.Context, incMsg *model.IncomingMessage, entityType, entityId string) ([]*model.Message, error)
	ChatStreamInSession(ctx context.Context, incMsg *model.IncomingMessage, entityType, entityId string) (*http.Response, *model.AuxMessageData, func(rawResponse []byte) error, error)
	ToolInSession(ctx context.Context, toolReq *model.ToolRequest, toolName string) ([]*model.Message, error)
	ToolStreamInSession(ctx context.Context, toolReq *model.ToolRequest, toolName string) (*model.StreamedTurn, error)
	RunAgentSession(ctx context.Context, req *model.AgentSessionRequest) (*model.AgentSessionResult, error)
	ValidateAgentSessionRequest(req *model.AgentSessionRequest) error
	ResolveDelegationStream(ctx context.Context, childSession *model.AssistantSession, childFinalText string) (*model.StreamedTurn, error)
	ExecuteTool(ctx context.Context, selector string, toolName string, toolReq *model.ToolRequest) (*model.ToolResponse, error)
	Balance(ctx context.Context, aiModel string) (*model.BalanceResponse, error)
	Health(ctx context.Context, aiModel string) (*model.HealthResponse, error)
	SaveAgent(ctx context.Context, originalName string, agent *model.StoredAgent) error
	DeleteAgent(ctx context.Context, name string) error
	SaveSkill(ctx context.Context, originalName string, skill *model.StoredSkill) error
	DeleteSkill(ctx context.Context, name string) error
	ListAutomations(ctx context.Context) ([]*model.Automation, error)
	GetAutomation(ctx context.Context, id string) (*model.Automation, error)
	SaveAutomation(ctx context.Context, automation *model.Automation) error
	DeleteAutomation(ctx context.Context, id string) error
	GetAutomationRunHistory(ctx context.Context, automationId string, limit, offset int) (*model.AutomationRunHistory, error)
	ListAutomationRuns(ctx context.Context, filter *model.AutomationRunFilter) (*model.AutomationRunPage, error)
	GetAutomationRunDetails(ctx context.Context, automationId, runId string, alertLimit int) (*model.AutomationRunDetails, error)
	GetAutomationActivity(ctx context.Context) (*model.AutomationActivity, error)
	// RunAutomationNow starts one run of the automation immediately, whether or not it is
	// enabled or due, and returns the opened run.
	RunAutomationNow(ctx context.Context, id string) (*model.AutomationRunRecord, error)
	// StopAutomationRun stops the automation's in-flight run, if it is runId, without waiting
	// for it to end; with disable, it stops whatever run is in flight and turns the automation off.
	StopAutomationRun(ctx context.Context, id, runId string, disable bool) error
	Embed(ctx context.Context, aiModel string, input []string) (*model.EmbeddingResponse, error)
	ListMemories(ctx context.Context, filter *model.MemoryFilter) (*model.MemoryResults, error)
	SaveMemory(ctx context.Context, mem *model.Memory) error
	RemoveMemory(ctx context.Context, id string) error
	FilterEvents(events []*model.EventRecord, extraFields ...string) []map[string]any
	AttachInvestigation(ctx context.Context, socId string, sessionId string) error
	DetachInvestigation(ctx context.Context, socId string, sessionId string) error
	DetachSessionInvestigation(ctx context.Context, sessionId string) error
	CloneSessionOntoAlert(ctx context.Context, sessionId string, socId string) (*model.AssistantSession, error)
	UpdateSessionTag(ctx context.Context, sessionId string, tag string, present bool) error
	// Status is model.AssistantStatusFault when the assistant needs an admin's attention.
	Status() string
}

type AssistantAdapter interface {
	Protocol() string
	SendMessage(ctx context.Context, req *model.ChatRequest) (*model.Message, error)
	SendMessageStream(ctx context.Context, req *model.ChatRequest) (*http.Response, *model.AuxMessageData, error)
	GetBalance(ctx context.Context) (*model.BalanceResponse, error)
	GetHealth(ctx context.Context) (*model.HealthResponse, error)
	Embed(ctx context.Context, req *model.EmbeddingRequest) (*model.EmbeddingResponse, error)
	SupportsEmbeddings() bool
}

//go:generate mockgen -destination mock/mock_assistantmanager.go -package mock . AssistantManager
