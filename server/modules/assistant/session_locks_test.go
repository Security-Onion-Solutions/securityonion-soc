// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/config"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	detectionsmock "github.com/security-onion-solutions/securityonion-soc/server/modules/detections/mock"
	"github.com/security-onion-solutions/securityonion-soc/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// --- sessionLocks ----------------------------------------------------------

// Without mutual exclusion this increments a non-atomic counter from many
// goroutines and the race detector / a wrong final count would flag it.
func TestSessionLocks_MutualExclusionPerKey(t *testing.T) {
	var locks sessionLocks
	const key = "session-a"
	const goroutines = 50
	const perGoroutine = 200

	counter := 0
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perGoroutine; j++ {
				locks.lock(key)
				counter++ // guarded by the per-key lock
				locks.unlock(key)
			}
		}()
	}
	wg.Wait()

	assert.Equal(t, goroutines*perGoroutine, counter)
}

func TestSessionLocks_IndependentKeysDoNotBlock(t *testing.T) {
	var locks sessionLocks

	locks.lock("session-a")
	defer locks.unlock("session-a")

	// A different key must be acquirable while session-a is held.
	acquired := make(chan struct{})
	go func() {
		locks.lock("session-b")
		locks.unlock("session-b")
		close(acquired)
	}()

	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("locking an independent key blocked on a different session's lock")
	}
}

func TestSessionLocks_PrunesUnusedEntries(t *testing.T) {
	var locks sessionLocks
	const key = "session-a"

	entryCount := func() int {
		locks.mu.Lock()
		defer locks.mu.Unlock()
		return len(locks.entries)
	}

	// Balanced lock/unlock leaves nothing behind.
	locks.lock(key)
	assert.Equal(t, 1, entryCount(), "entry exists while the lock is held")
	locks.unlock(key)
	assert.Equal(t, 0, entryCount(), "entry pruned after unlock")

	// tryLock + unlock also prunes.
	require.True(t, locks.tryLock(key))
	assert.Equal(t, 1, entryCount())
	locks.unlock(key)
	assert.Equal(t, 0, entryCount())

	// A failed tryLock drops its own reference; the holder keeps the entry.
	locks.lock(key)
	assert.False(t, locks.tryLock(key), "lock is already held")
	assert.Equal(t, 1, entryCount(), "a failed tryLock must not leave a dangling reference")
	locks.unlock(key)
	assert.Equal(t, 0, entryCount(), "entry pruned once the holder releases")

	// The entry survives while a second goroutine is blocked waiting on it, and is
	// pruned only once that waiter finishes.
	locks.lock(key)
	waiting := make(chan struct{})
	acquired := make(chan struct{})
	go func() {
		close(waiting)
		locks.lock(key) // blocks until the holder below releases
		close(acquired)
		locks.unlock(key)
	}()
	<-waiting
	assert.Eventually(t, func() bool { return entryCount() == 1 }, time.Second, 5*time.Millisecond,
		"entry must persist while a waiter is blocked on it")
	locks.unlock(key) // hand the lock to the waiter; must not delete the entry it holds
	<-acquired
	assert.Eventually(t, func() bool { return entryCount() == 0 }, time.Second, 5*time.Millisecond,
		"entry pruned after the waiter finishes")
}

// --- coalescing helpers ----------------------------------------------------

func TestToolResultInHistory(t *testing.T) {
	messages := []*model.Message{
		storedToolUseTurn("tu1", "tu2").Message,
		nil,
		buildToolResultMessage("tu1", &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil),
	}

	assert.True(t, toolResultInHistory(messages, "tu1"))
	assert.False(t, toolResultInHistory(messages, "tu2"), "tu2 has a tool_use but no tool_result yet")
	assert.False(t, toolResultInHistory(messages, ""), "an empty tool_use id never matches")
	assert.False(t, toolResultInHistory(nil, "tu1"))
}

func TestTurnAlreadyContinued(t *testing.T) {
	toolUse := storedToolUseTurn("tu1").Message
	resultTu1 := buildToolResultMessage("tu1", &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil)
	assistantReply := &model.Message{Role: "assistant", ContentBlocks: []model.ContentBlock{{Type: "text", Text: "done"}}}

	// Conversation still waiting for the model: trailing tool_result.
	assert.False(t, turnAlreadyContinued([]*model.Message{toolUse, resultTu1}))
	// Model already responded: trailing assistant turn.
	assert.True(t, turnAlreadyContinued([]*model.Message{toolUse, resultTu1, assistantReply}))
	// Trailing nils are skipped.
	assert.True(t, turnAlreadyContinued([]*model.Message{toolUse, resultTu1, assistantReply, nil}))
	assert.False(t, turnAlreadyContinued(nil))
}

// --- exactly-once continuation (integration) -------------------------------

// fakeAssistantstore is a minimal, thread-safe, read-your-writes store: a saved
// message is immediately visible to a subsequent read (mirroring the elastic
// store's WithRefresh("true")). Only the methods the continuation path touches do
// real work.
type fakeAssistantstore struct {
	mu       sync.Mutex
	msgs     map[string][]*model.StoredMessage
	sessions map[string]*model.AssistantSession
}

func newFakeAssistantstore() *fakeAssistantstore {
	return &fakeAssistantstore{
		msgs:     map[string][]*model.StoredMessage{},
		sessions: map[string]*model.AssistantSession{},
	}
}

func (f *fakeAssistantstore) seed(sessionId string, msg *model.Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs[sessionId] = append(f.msgs[sessionId], &model.StoredMessage{SessionId: sessionId, Message: msg})
}

func (f *fakeAssistantstore) SaveChat(_ context.Context, m *model.StoredMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs[m.SessionId] = append(f.msgs[m.SessionId], m)
	return nil
}

// The partial tag follows the elastic store: added by a partial save, removed by the
// finishing one.
func (f *fakeAssistantstore) SavePartialChat(_ context.Context, m *model.StoredMessage) error {
	if !slices.Contains(m.Tags, model.MessageTagPartial) {
		m.Tags = append(m.Tags, model.MessageTagPartial)
	}
	return f.saveStreaming(m)
}

func (f *fakeAssistantstore) FinishPartialChat(_ context.Context, m *model.StoredMessage) error {
	m.Tags = slices.DeleteFunc(m.Tags, func(tag string) bool { return tag == model.MessageTagPartial })
	return f.saveStreaming(m)
}

func (f *fakeAssistantstore) saveStreaming(m *model.StoredMessage) error {
	if m.Message == nil || m.Message.Id == "" {
		return errors.New("a streaming chat message requires a Message.Id")
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.upsert(m)
	return nil
}

// upsert mirrors the elastic store: a streaming message replaces the one already
// carrying its Message.Id instead of appending a second copy of the same turn.
func (f *fakeAssistantstore) upsert(m *model.StoredMessage) {
	// A caller reuses one record across a turn's flushes; keep the snapshot it
	// held at this flush rather than a pointer it will mutate again.
	saved := *m
	if m.Message != nil && m.Message.Id != "" {
		for i, existing := range f.msgs[m.SessionId] {
			if existing.Message != nil && existing.Message.Id == m.Message.Id {
				f.msgs[m.SessionId][i] = &saved
				return
			}
		}
	}

	f.msgs[m.SessionId] = append(f.msgs[m.SessionId], &saved)
}

func (f *fakeAssistantstore) messages(sessionId string) []*model.StoredMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*model.StoredMessage, len(f.msgs[sessionId]))
	copy(out, f.msgs[sessionId])
	return out
}

func (f *fakeAssistantstore) session(sessionId string) *model.AssistantSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sessions[sessionId]
}

func (f *fakeAssistantstore) GetChatHistory(_ context.Context, s *model.AssistantSession) ([]*model.StoredMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src := f.msgs[s.SessionId]
	out := make([]*model.StoredMessage, len(src))
	copy(out, src)
	return out, nil
}

func (f *fakeAssistantstore) GetChatHistoryOutlines(ctx context.Context, sessions []*model.AssistantSession) ([][]*model.StoredMessage, error) {
	out := make([][]*model.StoredMessage, len(sessions))
	for i, s := range sessions {
		out[i], _ = f.GetChatHistory(ctx, s)
	}
	return out, nil
}

func (f *fakeAssistantstore) countToolResults(sessionId, toolUseId string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, sm := range f.msgs[sessionId] {
		if sm == nil || sm.Message == nil {
			continue
		}
		for _, cb := range sm.Message.ContentBlocks {
			if cb.ToolResult != nil && cb.ToolResult.ToolUseId == toolUseId {
				n++
			}
		}
	}
	return n
}

func (f *fakeAssistantstore) GetSessions(_ context.Context, opts ...model.GetSessionsOpt) ([]*model.AssistantSession, error) {
	o := &model.GetSessionsOpts{}
	for _, opt := range opts {
		opt(o)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// Honor a session-id filter so loadTurnSession returns the session the caller
	// asked for (and loadSessionHistory then reads the right history).
	if ids := o.SessionIds(); ids != nil {
		out := []*model.AssistantSession{}
		for _, id := range ids {
			if sess, ok := f.sessions[id]; ok {
				out = append(out, sess)
			} else if _, ok := f.msgs[id]; ok {
				out = append(out, &model.AssistantSession{SessionId: id})
			}
		}
		return out, nil
	}
	return []*model.AssistantSession{{SessionId: "default-session"}}, nil
}
func (f *fakeAssistantstore) DoesUserOwnSession(_ context.Context, _, sessionId string) (bool, bool, bool, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, exists := f.msgs[sessionId]
	return exists, exists, false, "", nil
}
func (f *fakeAssistantstore) CloneSession(_ context.Context, _, _, _ string) (*model.AssistantSession, error) {
	return nil, errors.New("not implemented")
}
func (f *fakeAssistantstore) ToggleSessionsTag(_ context.Context, _ []string, _ string, _ bool) error {
	return errors.New("not implemented")
}
func (f *fakeAssistantstore) CreateSession(_ context.Context, sess *model.AssistantSession) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	saved := *sess
	f.sessions[sess.SessionId] = &saved
	return nil
}
func (f *fakeAssistantstore) DeleteSession(_ context.Context, _ string) error { return nil }
func (f *fakeAssistantstore) FindSessionsPendingMemoryScan(_ context.Context, _ *time.Time, _ int) ([]*model.AssistantSessionDetails, error) {
	return nil, nil
}
func (f *fakeAssistantstore) UpdateSessionMemoryScanIndex(_ context.Context, _ string, _ int) error {
	return nil
}
func (f *fakeAssistantstore) IncrementSessionMemoryErrors(_ context.Context, _ string) error {
	return nil
}
func (f *fakeAssistantstore) GetUsage(_ context.Context, _, _ time.Time) ([]*model.UserUsage, error) {
	return nil, nil
}

// newCoordinatorWithStore builds a coordinator wired to a stateful store and a
// MakeRequest stub that counts model dispatches and returns a fresh stream each call.
func newCoordinatorWithStore(t *testing.T, ctrl *gomock.Controller, store server.Assistantstore, sends *int32) *AssistantCoordinator {
	t.Helper()

	mockIO := detectionsmock.NewMockIOManager(ctrl)
	mockIO.EXPECT().MakeRequest(gomock.Any(), true).DoAndReturn(
		func(_ *http.Request, _ bool) (*http.Response, error) {
			atomic.AddInt32(sends, 1)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("data: [DONE]\n\n"))}, nil
		}).AnyTimes()

	srv := &server.Server{
		Assistantstore: store,
		Host:           &web.Host{Version: "1.0.0"},
		Config: &config.ServerConfig{
			ClientParams: model.ClientParameters{
				AssistantParams: model.AssistantParameters{
					AvailableModels: []model.ModelParameters{{ID: "test-model", Adapter: "MyAdapter"}},
				},
			},
		},
	}

	return &AssistantCoordinator{
		srv:       srv,
		IOManager: mockIO,
		adapters: map[string]server.AssistantAdapter{
			"MyAdapter": &SOAiCloudAdapter{apiUrl: "https://api.example.com", srv: srv, IOManager: mockIO},
		},
		toolConfig: []byte(`{"tools": [], "tool_choice": {"auto": {}}}`),
		// Real polling attempts, but zero delay: tests supply complete history, so
		// the few persist-only cases (no tool_use turn present) mustn't sleep.
		toolUseTurnAttempts: DEFAULT_TOOL_USE_TURN_ATTEMPTS,
	}
}

func userCtx() context.Context {
	return context.WithValue(context.Background(), web.ContextKeyRequestorId, "test-user")
}

// The crux: several parallel tool results for one model turn, dispatched concurrently,
// must produce exactly one model continuation and exactly one stored tool_result per
// tool_use -- no stall, no double-send, no duplicate docs. continueWithToolResult
// takes the per-session lock itself, so the goroutines call it directly.
func TestContinueWithToolResult_ExactlyOnceUnderConcurrency(t *testing.T) {
	const sessionId = "concurrent-session"
	ids := []string{"tu1", "tu2", "tu3"}

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn(ids...).Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newCoordinatorWithStore(t, ctrl, store, &sends)

	sess := &model.AssistantSession{SessionId: sessionId}
	turns := make([]*model.StreamedTurn, len(ids))
	errs := make([]error, len(ids))

	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			toolMsg := buildToolResultMessage(id, &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil)
			// waitForLock: exercise the coalescing/serialization path (the fail-fast path
			// is covered by TestContinueWithToolResult_BusyReturnsError).
			turns[i], errs[i] = ac.continueWithToolResult(userCtx(), sess, sessionId, "test-model@MyAdapter", toolMsg, nil, waitForLock)
		}(i, id)
	}
	wg.Wait()

	senders := 0
	for i := range ids {
		require.NoError(t, errs[i])
		require.NotNil(t, turns[i])
		if turns[i].Response != nil {
			senders++
			turns[i].Response.Body.Close()
		}
	}

	assert.Equal(t, int32(1), atomic.LoadInt32(&sends), "exactly one model continuation must be dispatched")
	assert.Equal(t, 1, senders, "exactly one request must own the continuation; the rest are persist-only")
	for _, id := range ids {
		assert.Equal(t, 1, store.countToolResults(sessionId, id), "each tool_use must have exactly one stored result")
	}
}

// A timeout-retry of the tool whose result already drove the continuation, arriving
// after that continuation has been persisted, must not dispatch a second model turn
// nor duplicate the stored result.
func TestContinueWithToolResult_RetryDoesNotDoubleSend(t *testing.T) {
	const sessionId = "retry-session"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newCoordinatorWithStore(t, ctrl, store, &sends)

	sess := &model.AssistantSession{SessionId: sessionId}
	result := func() *model.Message {
		return buildToolResultMessage("tu1", &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil)
	}

	// First request continues the turn (the sole tool_use is now answered).
	turn, err := ac.continueWithToolResult(userCtx(), sess, sessionId, "test-model@MyAdapter", result(), nil, failFast)
	require.NoError(t, err)
	require.NotNil(t, turn.Response)
	turn.Response.Body.Close()
	assert.Equal(t, int32(1), atomic.LoadInt32(&sends))

	// The continuation finishes: the handler runs finalize once the stream completes,
	// which persists the assistant response and releases the session lock (#1). The
	// [DONE] stream yields no message, so seed the assistant reply the model produced.
	require.NoError(t, turn.Finalize([]byte("data: [DONE]\n\n")))
	store.seed(sessionId, &model.Message{Role: "assistant", ContentBlocks: []model.ContentBlock{{Type: "text", Text: "all clear"}}})

	// Retry after completion: rejected by the durable "already continued" check.
	retry, err := ac.continueWithToolResult(userCtx(), sess, sessionId, "test-model@MyAdapter", result(), nil, failFast)
	require.NoError(t, err)
	assert.Nil(t, retry.Response, "a retry after the continuation landed must be persist-only")
	assert.Equal(t, int32(1), atomic.LoadInt32(&sends), "no second model continuation on retry")
	assert.Equal(t, 1, store.countToolResults(sessionId, "tu1"), "a retried tool_result must not be duplicated")
}

// A fresh client tool request (failFast) whose session is already running a tool turn
// returns ErrToolTurnBusy immediately instead of blocking, so the handler can answer
// 409 and the client can retry.
func TestContinueWithToolResult_BusyReturnsError(t *testing.T) {
	const sessionId = "busy-session"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newCoordinatorWithStore(t, ctrl, store, &sends)

	// Simulate another tool turn already holding the session lock.
	ac.sessionLocks.lock(sessionId)

	sess := &model.AssistantSession{SessionId: sessionId}
	toolMsg := buildToolResultMessage("tu1", &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil)

	turn, err := ac.continueWithToolResult(userCtx(), sess, sessionId, "test-model@MyAdapter", toolMsg, nil, failFast)
	assert.ErrorIs(t, err, server.ErrToolTurnBusy)
	assert.Nil(t, turn)
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends), "a busy request must not dispatch or persist anything")
	assert.Equal(t, 0, store.countToolResults(sessionId, "tu1"), "a busy request must not save a result")

	// Once the lock frees, the same request succeeds.
	ac.sessionLocks.unlock(sessionId)
	turn, err = ac.continueWithToolResult(userCtx(), sess, sessionId, "test-model@MyAdapter", toolMsg, nil, failFast)
	require.NoError(t, err)
	require.NotNil(t, turn.Response)
	turn.Response.Body.Close()
}

// --- check-busy-before-execute (ToolInSession) -----------------------------

// A busy session must turn a fresh client tool request away (ErrToolTurnBusy) BEFORE
// the tool runs, so a client retry of a 409'd request never re-executes a (possibly
// non-idempotent) tool. Once the lock frees, the tool executes exactly once.
func TestToolInSession_BusyRejectsBeforeExecutingTool(t *testing.T) {
	const sessionId = "busy-exec-session"

	store := newFakeAssistantstore()
	// Two parallel tool_uses so the eventual (non-busy) continuation coalesces
	// (persist-only) instead of dispatching to the model.
	store.seed(sessionId, storedToolUseTurn("tu1", "tu2").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newCoordinatorWithStore(t, ctrl, store, &sends)

	var executed int32
	ac.FunctionLibrary = map[string]Tool{
		"query_events": &mockTool{
			name: "query_events",
			executeFunc: func(context.Context, *server.Server, *model.ToolRequest) (*model.ToolResponse, error) {
				atomic.AddInt32(&executed, 1)
				return &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil
			},
		},
	}

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}

	// Simulate another tool turn already holding the session lock.
	ac.sessionLocks.lock(sessionId)
	_, err := ac.ToolInSession(userCtx(), req, "query_events")
	assert.ErrorIs(t, err, server.ErrToolTurnBusy)
	assert.Equal(t, int32(0), atomic.LoadInt32(&executed), "a busy session must reject before executing the tool")
	assert.Equal(t, 0, store.countToolResults(sessionId, "tu1"), "a busy request must not persist a result")

	// Once the lock frees, the same request executes the tool exactly once and
	// coalesces (tu2 still unresolved), persisting its result without dispatching.
	ac.sessionLocks.unlock(sessionId)
	resp, err := ac.ToolInSession(userCtx(), req, "query_events")
	require.NoError(t, err)
	assert.Empty(t, resp)
	assert.Equal(t, int32(1), atomic.LoadInt32(&executed), "the tool must execute exactly once")
	assert.Equal(t, 1, store.countToolResults(sessionId, "tu1"))
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends), "a coalesced continuation must not dispatch")
}

// The grant follows the session's stored agent, not the plain model the client sends.
func TestToolInSession_GrantUsesTurnAgent(t *testing.T) {
	tests := map[string]struct {
		sessionAgent string
		turnAgent    string
		granted      bool
	}{
		"legacy turn uses the session's agent":       {sessionAgent: "Hunter", granted: true},
		"legacy turn, session's agent lacks it":      {sessionAgent: "Loner"},
		"switched to an agent that grants the tool":  {sessionAgent: "Loner", turnAgent: "Hunter", granted: true},
		"switched to an agent that doesn't grant it": {sessionAgent: "Hunter", turnAgent: "Loner"},
	}

	for name, tc := range tests {
		for _, streaming := range []bool{false, true} {
			testName := name
			if streaming {
				testName += " streaming"
			}
			t.Run(testName, func(t *testing.T) {
				const sessionId = "agent-session"

				store := newFakeAssistantstore()
				store.sessions[sessionId] = &model.AssistantSession{SessionId: sessionId, Model: tc.sessionAgent}
				// Two tool_uses so the continuation coalesces instead of dispatching.
				store.seed(sessionId, storedToolUseTurn("tu1", "tu2").Message)
				store.msgs[sessionId][0].Model = tc.turnAgent

				ctrl := gomock.NewController(t)
				defer ctrl.Finish()
				var sends int32
				ac := newCoordinatorWithStore(t, ctrl, store, &sends)
				ac.isAgentic = true
				ac.agents = map[string]model.Agent{
					"Hunter": {Name: "Hunter", Enabled: true, AllowedSkills: []string{"Hunt"}, CanDelegateTo: []string{}},
					"Loner":  {Name: "Loner", Enabled: true, AllowedSkills: []string{}, CanDelegateTo: []string{}},
				}
				ac.SkillLibrary = map[string]model.Skill{"Hunt": {Name: "Hunt", Tools: []string{"query_events"}, Enabled: true}}

				var executed int32
				ac.FunctionLibrary = map[string]Tool{
					"query_events": &mockTool{name: "query_events", executeFunc: func(context.Context, *server.Server, *model.ToolRequest) (*model.ToolResponse, error) {
						atomic.AddInt32(&executed, 1)
						return &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil
					}},
				}

				req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}
				var err error
				if streaming {
					_, err = ac.ToolStreamInSession(userCtx(), req, "query_events")
				} else {
					_, err = ac.ToolInSession(userCtx(), req, "query_events")
				}
				require.NoError(t, err)

				results := toolResults(store.messages(sessionId))
				require.Len(t, results, 1)

				wantModel := tc.turnAgent
				if wantModel == "" {
					wantModel = tc.sessionAgent
				}
				stored := store.msgs[sessionId]
				assert.Equal(t, wantModel, stored[len(stored)-1].Model, "the continuation runs as the turn's agent")

				if tc.granted {
					assert.Equal(t, int32(1), atomic.LoadInt32(&executed))
					assert.False(t, results[0].IsError)
				} else {
					assert.Equal(t, int32(0), atomic.LoadInt32(&executed))
					assert.True(t, results[0].IsError)
					assert.Equal(t, ErrToolNotGranted.Error(), results[0].Content[0].Text)
				}
			})
		}
	}
}

// A retried tool request (the UI resends a POST whose long-running tool timed out)
// that lands AFTER the tool's result was persisted is turned away with
// ErrToolAlreadyResolved (400) without re-executing the tool, dispatching a second
// model turn, or duplicating the stored result.
func TestToolInSession_RetryAfterContinuationAlreadyResolved(t *testing.T) {
	const sessionId = "retry-resolved-session"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message)
	store.seed(sessionId, buildToolResultMessage("tu1", &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil))
	store.seed(sessionId, &model.Message{Role: "assistant", ContentBlocks: []model.ContentBlock{{Type: "text", Text: "all clear"}}})

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newCoordinatorWithStore(t, ctrl, store, &sends)

	var executed int32
	ac.FunctionLibrary = map[string]Tool{
		"query_events": &mockTool{
			name: "query_events",
			executeFunc: func(context.Context, *server.Server, *model.ToolRequest) (*model.ToolResponse, error) {
				atomic.AddInt32(&executed, 1)
				return &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil
			},
		},
	}

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}
	_, err := ac.ToolInSession(userCtx(), req, "query_events")

	assert.ErrorIs(t, err, server.ErrToolAlreadyResolved)
	assert.Equal(t, int32(0), atomic.LoadInt32(&executed), "a resolved tool_use must not re-execute the tool")
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends), "no second model dispatch on a retry")
	assert.Equal(t, 1, store.countToolResults(sessionId, "tu1"), "a retried tool_result must not be duplicated")

	require.True(t, ac.sessionLocks.tryLock(sessionId), "validation failure must release the lock")
	ac.sessionLocks.unlock(sessionId)
}

// --- acquireTurnLock -------------------------------------------------------

func TestAcquireTurnLock_FailFastBusyReturnsError(t *testing.T) {
	ac := &AssistantCoordinator{}
	ac.sessionLocks.lock("s")
	defer ac.sessionLocks.unlock("s")

	release, err := ac.acquireTurnLock("s", failFast)
	assert.ErrorIs(t, err, server.ErrToolTurnBusy)
	release() // the busy path's release must be a safe no-op
	assert.False(t, ac.sessionLocks.tryLock("s"), "a busy failFast must not have taken the lock")
}

func TestAcquireTurnLock_WaitForLockAcquiresAndReleases(t *testing.T) {
	ac := &AssistantCoordinator{}

	release, err := ac.acquireTurnLock("s", waitForLock)
	require.NoError(t, err)
	assert.False(t, ac.sessionLocks.tryLock("s"), "lock must be held after waitForLock")

	release()
	require.True(t, ac.sessionLocks.tryLock("s"), "release must free the lock")
	ac.sessionLocks.unlock("s")
}

func TestAcquireTurnLock_LockHeldReleaseIsNoop(t *testing.T) {
	ac := &AssistantCoordinator{}
	ac.sessionLocks.lock("s")
	defer ac.sessionLocks.unlock("s")

	release, err := ac.acquireTurnLock("s", lockHeld)
	require.NoError(t, err)
	release() // must not touch the caller's lock
	assert.False(t, ac.sessionLocks.tryLock("s"), "lockHeld release must leave the caller's lock held")
}

func TestAcquireTurnLock_ReleaseIsIdempotent(t *testing.T) {
	ac := &AssistantCoordinator{}

	release, err := ac.acquireTurnLock("s", waitForLock)
	require.NoError(t, err)
	release()
	release() // second call must be a no-op, not an unlock of an already-free lock

	require.True(t, ac.sessionLocks.tryLock("s"))
	ac.sessionLocks.unlock("s")
}

// --- shouldPersistOnly -----------------------------------------------------

func TestShouldPersistOnly(t *testing.T) {
	toolUse := storedToolUseTurn("tu1").Message
	twoUses := storedToolUseTurn("tu1", "tu2").Message
	resultTu1 := buildToolResultMessage("tu1", &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil)
	assistantReply := &model.Message{Role: "assistant", ContentBlocks: []model.ContentBlock{{Type: "text", Text: "done"}}}

	// The tool_use turn hasn't landed yet -> wait.
	assert.True(t, shouldPersistOnly(false, []*model.Message{toolUse, resultTu1}))
	// A sibling tool_use is still unresolved -> wait.
	assert.True(t, shouldPersistOnly(true, []*model.Message{twoUses, resultTu1}))
	// The model already answered this batch (a post-continuation retry) -> don't dispatch again.
	assert.True(t, shouldPersistOnly(true, []*model.Message{toolUse, resultTu1, assistantReply}))
	// Turn present, all tool_uses answered, not yet continued -> dispatch.
	assert.False(t, shouldPersistOnly(true, []*model.Message{toolUse, resultTu1}))
}

// --- lock held through finalize (#1) ---------------------------------------

func newStreamLockCoordinator(t *testing.T, ctrl *gomock.Controller, store server.Assistantstore, sends *int32) *AssistantCoordinator {
	ac := newCoordinatorWithStore(t, ctrl, store, sends)
	ac.FunctionLibrary = map[string]Tool{
		"query_events": &mockTool{
			name: "query_events",
			executeFunc: func(context.Context, *server.Server, *model.ToolRequest) (*model.ToolResponse, error) {
				return &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil
			},
		},
	}
	return ac
}

// A dispatched streaming turn must keep the session lock held until the handler runs
// finalize (which persists the assistant turn), so a retry racing the in-flight stream
// is turned away rather than dispatching a second continuation.
func TestToolStreamInSession_HoldsLockUntilFinalize(t *testing.T) {
	const sessionId = "stream-lock-session"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message) // sole tool_use -> dispatches

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newStreamLockCoordinator(t, ctrl, store, &sends)

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}
	turn, err := ac.ToolStreamInSession(userCtx(), req, "query_events")
	require.NoError(t, err)
	require.NotNil(t, turn.Response, "the turn must dispatch")
	turn.Response.Body.Close()
	assert.Equal(t, int32(1), atomic.LoadInt32(&sends))

	// Lock is held: a fresh client request fails fast instead of double-dispatching.
	assert.False(t, ac.sessionLocks.tryLock(sessionId), "lock must stay held until finalize runs")

	// The handler runs finalize once the stream completes; that releases the lock.
	require.NoError(t, turn.Finalize([]byte("data: [DONE]\n\n")))
	require.True(t, ac.sessionLocks.tryLock(sessionId), "finalize must release the lock")
	ac.sessionLocks.unlock(sessionId)
}

// A persist-only streaming turn (a sibling tool_use is still unresolved) has no
// finalize to run, so it must release the lock on return.
func TestToolStreamInSession_PersistOnlyReleasesLock(t *testing.T) {
	const sessionId = "stream-persistonly-session"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1", "tu2").Message) // sibling unresolved -> persist-only

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newStreamLockCoordinator(t, ctrl, store, &sends)

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}
	turn, err := ac.ToolStreamInSession(userCtx(), req, "query_events")
	require.NoError(t, err)
	assert.Nil(t, turn.Response, "a sibling tool_use is unresolved -> persist-only")
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends), "a coalesced turn must not dispatch")

	require.True(t, ac.sessionLocks.tryLock(sessionId), "persist-only must release the lock on return")
	ac.sessionLocks.unlock(sessionId)
}

// --- validateToolRequest (ToolInSession / ToolStreamInSession) ---------------

// newValidationCoordinator builds a coordinator on the fake store whose
// query_events tool counts executions, for asserting that a rejected request
// never runs the tool.
func newValidationCoordinator(t *testing.T, ctrl *gomock.Controller, store server.Assistantstore, sends *int32, executed *int32) *AssistantCoordinator {
	t.Helper()
	ac := newCoordinatorWithStore(t, ctrl, store, sends)
	ac.FunctionLibrary = map[string]Tool{
		"query_events": &mockTool{
			name: "query_events",
			executeFunc: func(context.Context, *server.Server, *model.ToolRequest) (*model.ToolResponse, error) {
				atomic.AddInt32(executed, 1)
				return &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil
			},
		},
	}
	return ac
}

// A tool request whose toolUseId matches no tool_use in the session must be turned
// away (404) before the tool executes, and must release the lock.
func TestToolInSession_UnknownToolUseIs404(t *testing.T) {
	const sessionId = "validate-unknown-tooluse"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends, executed int32
	ac := newValidationCoordinator(t, ctrl, store, &sends, &executed)

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu-missing", Model: "test-model@MyAdapter"}
	_, err := ac.ToolInSession(userCtx(), req, "query_events")

	assert.ErrorIs(t, err, server.ErrToolUseNotFound)
	assert.Equal(t, int32(0), atomic.LoadInt32(&executed), "an unknown tool_use must not execute the tool")
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends))
	assert.Equal(t, 0, store.countToolResults(sessionId, "tu-missing"))

	require.True(t, ac.sessionLocks.tryLock(sessionId), "validation failure must release the lock")
	ac.sessionLocks.unlock(sessionId)
}

// A tool request against a session that doesn't exist is a 404: with no session
// there is no pending tool request to approve.
func TestToolInSession_UnknownSessionIs404(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends, executed int32
	ac := newValidationCoordinator(t, ctrl, newFakeAssistantstore(), &sends, &executed)

	req := &model.ToolRequest{SessionId: "no-such-session", ToolUseId: "tu1", Model: "test-model@MyAdapter"}
	_, err := ac.ToolInSession(userCtx(), req, "query_events")

	assert.ErrorIs(t, err, server.ErrToolUseNotFound)
	assert.Equal(t, int32(0), atomic.LoadInt32(&executed))
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends))
}

// Approving a real tool_use under a different tool name must not run anything: the
// request is not describing the tool the assistant asked for.
func TestToolInSession_NameMismatchRejected(t *testing.T) {
	const sessionId = "validate-name-mismatch"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message) // Name: query_events

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends, executed int32
	ac := newValidationCoordinator(t, ctrl, store, &sends, &executed)

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}
	_, err := ac.ToolInSession(userCtx(), req, "ack_alerts")

	assert.ErrorIs(t, err, server.ErrToolRequestMismatch)
	assert.Equal(t, int32(0), atomic.LoadInt32(&executed))
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends))
}

// Approving a real tool_use with different params must not run anything either.
func TestToolInSession_ParamsMismatchRejected(t *testing.T) {
	const sessionId = "validate-params-mismatch"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedNamedToolUseTurn("query_events", json.RawMessage(`{"q":"x"}`), "tu1").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends, executed int32
	ac := newValidationCoordinator(t, ctrl, store, &sends, &executed)

	req := &model.ToolRequest{
		SessionId: sessionId,
		ToolUseId: "tu1",
		Params:    json.RawMessage(`{"q":"y"}`),
		Model:     "test-model@MyAdapter",
	}
	_, err := ac.ToolInSession(userCtx(), req, "query_events")

	assert.ErrorIs(t, err, server.ErrToolRequestMismatch)
	assert.Equal(t, int32(0), atomic.LoadInt32(&executed))
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends))
}

// Params comparison is semantic: the UI re-serializes the tool input with
// JSON.stringify, so key order and whitespace differences must still approve.
func TestToolStreamInSession_ParamsCompareSemantically(t *testing.T) {
	const sessionId = "validate-params-semantic"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedNamedToolUseTurn("query_events", json.RawMessage(`{"a":1,"b":[1,2]}`), "tu1").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newStreamLockCoordinator(t, ctrl, store, &sends)

	req := &model.ToolRequest{
		SessionId: sessionId,
		ToolUseId: "tu1",
		Params:    json.RawMessage(` { "b": [1, 2], "a": 1 } `),
		Model:     "test-model@MyAdapter",
	}
	turn, err := ac.ToolStreamInSession(userCtx(), req, "query_events")
	require.NoError(t, err, "reordered/whitespaced params must still match")
	require.NotNil(t, turn.Response, "the turn must dispatch")
	turn.Response.Body.Close()
	assert.Equal(t, int32(1), atomic.LoadInt32(&sends))

	require.NoError(t, turn.Finalize([]byte("data: [DONE]\n\n")))
}

// Streaming twin of the unknown-tool_use 404: rejected before execution, lock freed.
func TestToolStreamInSession_UnknownToolUseIs404(t *testing.T) {
	const sessionId = "stream-validate-unknown"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newStreamLockCoordinator(t, ctrl, store, &sends)

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu-missing", Model: "test-model@MyAdapter"}
	turn, err := ac.ToolStreamInSession(userCtx(), req, "query_events")

	assert.ErrorIs(t, err, server.ErrToolUseNotFound)
	assert.Nil(t, turn)
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends))

	require.True(t, ac.sessionLocks.tryLock(sessionId), "validation failure must release the lock")
	ac.sessionLocks.unlock(sessionId)
}

// Streaming twin of the already-resolved 400: a tool_use with a persisted result
// must not re-execute, re-dispatch, or duplicate the stored result.
func TestToolStreamInSession_AlreadyResolvedIs400(t *testing.T) {
	const sessionId = "stream-validate-resolved"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message)
	store.seed(sessionId, buildToolResultMessage("tu1", &model.ToolResponse{ToolName: "query_events", Result: "ok"}, nil))

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newStreamLockCoordinator(t, ctrl, store, &sends)

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}
	turn, err := ac.ToolStreamInSession(userCtx(), req, "query_events")

	assert.ErrorIs(t, err, server.ErrToolAlreadyResolved)
	assert.Nil(t, turn)
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends))
	assert.Equal(t, 1, store.countToolResults(sessionId, "tu1"), "the stored result must not be duplicated")

	require.True(t, ac.sessionLocks.tryLock(sessionId), "validation failure must release the lock")
	ac.sessionLocks.unlock(sessionId)
}

// Validation covers the Rejected branch too: rejecting a tool_use the session never
// asked for is a 404 and records nothing.
func TestToolStreamInSession_Rejected_ValidationApplies(t *testing.T) {
	const sessionId = "stream-validate-rejected"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newStreamLockCoordinator(t, ctrl, store, &sends)

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu-missing", Model: "test-model@MyAdapter", Rejected: true}
	turn, err := ac.ToolStreamInSession(userCtx(), req, "query_events")

	assert.ErrorIs(t, err, server.ErrToolUseNotFound)
	assert.Nil(t, turn)
	assert.Equal(t, int32(0), atomic.LoadInt32(&sends))
	assert.Equal(t, 0, store.countToolResults(sessionId, "tu-missing"), "a 404'd rejection must not record a result")

	require.True(t, ac.sessionLocks.tryLock(sessionId), "validation failure must release the lock")
	ac.sessionLocks.unlock(sessionId)
}

// A dispatched rejection turn must keep the session lock until finalize, exactly
// like an approved tool's turn (guards the failFast -> lockHeld+handOff refactor).
func TestToolStreamInSession_Rejected_HoldsLockUntilFinalize(t *testing.T) {
	const sessionId = "stream-reject-lock"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message) // sole tool_use -> dispatches

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newStreamLockCoordinator(t, ctrl, store, &sends)

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter", Rejected: true}
	turn, err := ac.ToolStreamInSession(userCtx(), req, "query_events")
	require.NoError(t, err)
	require.NotNil(t, turn.Response, "the rejection turn must dispatch")
	turn.Response.Body.Close()
	assert.Equal(t, int32(1), atomic.LoadInt32(&sends))
	assert.Equal(t, 1, store.countToolResults(sessionId, "tu1"), "the rejection tool_result must be persisted")

	assert.False(t, ac.sessionLocks.tryLock(sessionId), "lock must stay held until finalize runs")

	require.NoError(t, turn.Finalize([]byte("data: [DONE]\n\n")))
	require.True(t, ac.sessionLocks.tryLock(sessionId), "finalize must release the lock")
	ac.sessionLocks.unlock(sessionId)
}

// Validation must tolerate the known persist race: the assistant turn carrying the
// tool_use is saved asynchronously after it streams, so a fast approval can arrive
// first. awaitToolUseTurn's bounded polling inside validation must see the turn
// land and let the request through instead of 404ing.
func TestToolStreamInSession_ValidationAwaitsLateToolUseTurn(t *testing.T) {
	const sessionId = "stream-validate-late-turn"

	store := newFakeAssistantstore()
	// The session exists (a user message is stored) but the tool_use turn hasn't
	// been persisted yet.
	store.seed(sessionId, &model.Message{Role: "user", ContentBlocks: []model.ContentBlock{{Type: "text", Text: "hi"}}})

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var sends int32
	ac := newStreamLockCoordinator(t, ctrl, store, &sends)
	// A real (small) backoff so the goroutine below can land the turn mid-poll.
	ac.toolUseTurnDelay = 5 * time.Millisecond

	// The session started on another model; the late turn's own model must win.
	store.sessions[sessionId] = &model.AssistantSession{SessionId: sessionId, Model: "other-model@MyAdapter"}

	// Simulate the streaming finalize persisting the tool_use turn a few polls in.
	go func() {
		time.Sleep(12 * time.Millisecond)
		_ = store.SaveChat(context.Background(), storedToolUseTurn("tu1").Message.PrepareForStorage(sessionId, nil, "test-model@MyAdapter"))
	}()

	req := &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}
	turn, err := ac.ToolStreamInSession(userCtx(), req, "query_events")
	require.NoError(t, err, "a late-persisted tool_use turn must still validate")
	require.NotNil(t, turn.Response, "the turn must dispatch once the tool_use lands")
	turn.Response.Body.Close()

	require.NoError(t, turn.Finalize([]byte("data: [DONE]\n\n")))

	stored := store.msgs[sessionId]
	assert.Equal(t, "test-model@MyAdapter", stored[len(stored)-1].Model, "the continuation runs as the late turn's model")
}

// --- user turns survive their request ------------------------------------

// newDetachGuardCoordinator streams through a MakeRequest stub that fails the test
// if the upstream request carries a cancelled context. upstream, when non-nil,
// receives the context the turn sent upstream.
func newDetachGuardCoordinator(t *testing.T, ctrl *gomock.Controller, store server.Assistantstore, upstream *context.Context) *AssistantCoordinator {
	t.Helper()

	mockIO := detectionsmock.NewMockIOManager(ctrl)
	mockIO.EXPECT().MakeRequest(gomock.Any(), true).DoAndReturn(
		func(req *http.Request, _ bool) (*http.Response, error) {
			assert.NoError(t, req.Context().Err(), "a user's turn must not carry their request's cancellation upstream")
			if upstream != nil {
				*upstream = req.Context()
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("data: [DONE]\n\n"))}, nil
		}).Times(1)

	srv := &server.Server{
		Assistantstore: store,
		Host:           &web.Host{Version: "1.0.0"},
		Config: &config.ServerConfig{
			ClientParams: model.ClientParameters{
				AssistantParams: model.AssistantParameters{
					AvailableModels: []model.ModelParameters{{ID: "test-model", Adapter: "MyAdapter"}},
				},
			},
		},
	}

	return &AssistantCoordinator{
		srv:       srv,
		IOManager: mockIO,
		adapters: map[string]server.AssistantAdapter{
			"MyAdapter": &SOAiCloudAdapter{apiUrl: "https://api.example.com", srv: srv, IOManager: mockIO},
		},
		toolConfig: []byte(`{"tools": [], "tool_choice": {"auto": {}}}`),
		FunctionLibrary: map[string]Tool{
			"query_events": &mockTool{name: "query_events"},
		},
		toolUseTurnAttempts: DEFAULT_TOOL_USE_TURN_ATTEMPTS,
	}
}

// Adapters now hand the caller's context to the upstream call so automation turns can
// be cancelled. A user's turn must therefore be detached before it gets there: a
// browser refresh cancels the request, and that must never abort a billed turn.
func TestChatStreamInSession_DetachesFromCancelledRequest(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	ac := newDetachGuardCoordinator(t, ctrl, newFakeAssistantstore(), nil)

	ctx, cancel := context.WithCancel(userCtx())
	cancel()

	response, _, _, err := ac.ChatStreamInSession(ctx, &model.IncomingMessage{SessionId: "user-chat", Msg: "hi", Model: "test-model@MyAdapter"}, "", "")
	require.NoError(t, err)
	response.Body.Close()
}

func TestToolStreamInSession_DetachesFromCancelledRequest(t *testing.T) {
	const sessionId = "user-tool"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	ac := newDetachGuardCoordinator(t, ctrl, store, nil)

	ctx, cancel := context.WithCancel(userCtx())
	cancel()

	turn, err := ac.ToolStreamInSession(ctx, &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}, "query_events")
	require.NoError(t, err)
	require.NotNil(t, turn.Response)
	turn.Response.Body.Close()
	require.NoError(t, turn.Finalize([]byte("data: [DONE]\n\n")))
}

// The detached turn context is bounded and released once finalize has persisted
// the turn, not when the entry point returns.
func TestChatStreamInSession_FinalizeReleasesDetachedCtx(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var upstream context.Context
	ac := newDetachGuardCoordinator(t, ctrl, newFakeAssistantstore(), &upstream)

	response, _, finalize, err := ac.ChatStreamInSession(userCtx(), &model.IncomingMessage{SessionId: "user-chat", Msg: "hi", Model: "test-model@MyAdapter"}, "", "")
	require.NoError(t, err)
	response.Body.Close()

	_, bounded := upstream.Deadline()
	assert.True(t, bounded)
	assert.NoError(t, upstream.Err(), "the turn context must outlive the entry point for finalize")

	require.NoError(t, finalize([]byte("data: [DONE]\n\n")))
	assert.ErrorIs(t, upstream.Err(), context.Canceled)
}

func TestToolStreamInSession_FinalizeReleasesDetachedCtx(t *testing.T) {
	const sessionId = "user-tool"

	store := newFakeAssistantstore()
	store.seed(sessionId, storedToolUseTurn("tu1").Message)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var upstream context.Context
	ac := newDetachGuardCoordinator(t, ctrl, store, &upstream)

	turn, err := ac.ToolStreamInSession(userCtx(), &model.ToolRequest{SessionId: sessionId, ToolUseId: "tu1", Model: "test-model@MyAdapter"}, "query_events")
	require.NoError(t, err)
	require.NotNil(t, turn.Response)
	turn.Response.Body.Close()

	_, bounded := upstream.Deadline()
	assert.True(t, bounded)
	assert.NoError(t, upstream.Err(), "the turn context must outlive the entry point for finalize")

	require.NoError(t, turn.Finalize([]byte("data: [DONE]\n\n")))
	assert.ErrorIs(t, upstream.Err(), context.Canceled)
}
