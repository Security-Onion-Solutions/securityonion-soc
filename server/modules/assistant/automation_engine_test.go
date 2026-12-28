// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package assistant

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/config"
	mockdb "github.com/security-onion-solutions/securityonion-soc/db/mock"
	"github.com/security-onion-solutions/securityonion-soc/execpool"
	"github.com/security-onion-solutions/securityonion-soc/licensing"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/module"
	"github.com/security-onion-solutions/securityonion-soc/rbac"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/server/modules/assistant/database"
	"github.com/security-onion-solutions/securityonion-soc/web"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// staticRows is a db.Rows whose Next always answers the same, so one scripted expectation
// serves every tick with no cursor shared between goroutines.
type staticRows struct{ next bool }

func (r staticRows) Next() bool        { return r.next }
func (r staticRows) Scan(...any) error { return nil }
func (r staticRows) Err() error        { return nil }
func (r staticRows) Close()            {}

type runClose struct {
	// The close context's state at write time; it is cancelled once the write returns.
	ctxErr              error
	runId, state, cause string
}

// countingConfigstore counts settings reads, which is how a test sees whether a tick re-read
// the automations.
type countingConfigstore struct {
	automationConfigstore

	mu    sync.Mutex
	reads atomic.Int64
}

func (c *countingConfigstore) LookupSetting(ctx context.Context, id string) (*model.Setting, error) {
	if id == ConfigSettingAutomations {
		c.reads.Add(1)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.automationConfigstore.LookupSetting(ctx, id)
}

// replace swaps the stored set the way a pillar edit does: nothing is woken, so the lock is
// what orders the write before the next timed read.
func (c *countingConfigstore) replace(settings ...*model.Setting) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.settings = settings
}

// engineFixture is an agentic coordinator whose store reads are scripted so every automation
// is always due, and whose run rows are recorded as they open and close.
type engineFixture struct {
	ac   *AssistantCoordinator
	cfg  *countingConfigstore
	mDB  *mockdb.MockDB
	kind *fakeAutomationKind

	mu     sync.Mutex
	opens  int
	lists  int
	ticks  int
	closes []runClose
	// The automation and starting user of each open, in order.
	opened []string
	// Each stopped close, as runId:automationId:stoppedBy.
	stoppedCloses []string
	// Each user a Stop marked a run's row with.
	marks []string
	// The live ids each tick's orphan sweep was given.
	sweeps [][]string
	// Runs inside each run open, on the worker and under configWriteMu.
	onOpen func()
}

func newBareEngineFixture(t *testing.T, stored ...*model.Automation) *engineFixture {
	t.Helper()

	f := &engineFixture{
		cfg:  &countingConfigstore{},
		mDB:  &mockdb.MockDB{},
		kind: &fakeAutomationKind{name: "alert_triage"},
	}
	f.cfg.settings = []*model.Setting{automationsSetting(t, stored...)}

	f.ac = &AssistantCoordinator{
		srv: &server.Server{
			Context:     context.Background(),
			Config:      &config.ServerConfig{},
			Configstore: f.cfg,
			Authorizer:  rbac.FakeAuthorizer{Authorized: true},
		},
		isAgentic:             true,
		AutomationKindLibrary: map[string]AutomationKind{"alert_triage": f.kind},
	}
	seedAutomationAgent(f.ac)
	f.ac.store = automationTestStore(f.mDB)
	f.ac.automationDefaultTickInterval = time.Hour
	f.ac.automationTickInterval.Store(int64(time.Hour))
	f.ac.execPool = f.ac.newExecPool()

	t.Cleanup(func() { require.NoError(t, f.ac.Stop()) })

	return f
}

func newEngineFixture(t *testing.T, stored ...*model.Automation) *engineFixture {
	t.Helper()

	f := newBareEngineFixture(t, stored...)
	f.scriptTicks()
	f.scriptOpenRun()
	f.scriptOpenItems()
	f.scriptCloseRun()

	return f
}

// scriptTicks answers the due query with no history, so every automation is always due, and
// records what each tick's orphan sweep was told is live.
func (f *engineFixture) scriptTicks() {
	f.mDB.On("Query", mock.Anything, sqlLike("FROM unnest($1::uuid[])"), mock.Anything).Run(func(mock.Arguments) {
		f.mu.Lock()
		f.ticks++
		f.mu.Unlock()
	}).Return(staticRows{}, nil)

	f.mDB.On("Query", mock.Anything, orphanSweepSQL, mock.Anything, ErrAutomationDeleted.Error()).
		Run(func(args mock.Arguments) {
			f.mu.Lock()
			f.sweeps = append(f.sweeps, args.Get(2).([]string))
			f.mu.Unlock()
		}).Return(rowsYielding(0), nil)
}

// The tick's sweep reaches pending work only.
var orphanSweepSQL = sqlLike("NOT (automation_id = ANY($1::uuid[]))", "state IN ('pending')")

func (f *engineFixture) sweepsSeen() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([][]string{}, f.sweeps...)
}

func (f *engineFixture) scriptOpenRun() {
	mRow := &mockdb.MockRow{}
	mRow.On("Scan", runRowScanArgs...).
		Run(func(args mock.Arguments) {
			f.mu.Lock()
			f.opens++
			n := f.opens
			f.mu.Unlock()

			*(args.Get(0).(*string)) = fmt.Sprintf("run-%d", n)
			*(args.Get(1).(*string)) = automationTestId
			*(args.Get(2).(*string)) = string(model.AutomationRunRunning)
		}).Return(nil)

	f.mDB.On("QueryRow", mock.Anything, sqlLike("INSERT INTO automation_runs"), mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			f.mu.Lock()
			f.opened = append(f.opened, args.String(2)+":"+args.String(3))
			onOpen := f.onOpen
			f.mu.Unlock()

			if onOpen != nil {
				onOpen()
			}
		}).Return(mRow)
}

func (f *engineFixture) scriptOpenRunInFlight() *mock.Call {
	mRow := &mockdb.MockRow{}
	mRow.On("Scan", runRowScanArgs...).
		Return(&pgconn.PgError{Code: "23505", ConstraintName: "idx_automation_runs_one_in_flight"})

	return f.mDB.On("QueryRow", mock.Anything, sqlLike("INSERT INTO automation_runs"), mock.Anything, mock.Anything).Return(mRow)
}

// One destination per column of an automation_runs row.
var runRowScanArgs = []any{mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything,
	mock.Anything, mock.Anything, mock.Anything, mock.Anything}

// scriptCloseAbandonedRun scripts the sweep of an unowned in-flight row, which no Stop marked,
// and counts its calls.
func (f *engineFixture) scriptCloseAbandonedRun(failed int) *atomic.Int32 {
	var calls atomic.Int32

	mTx := &mockdb.MockTx{}
	mTx.On("Query", mock.Anything, sqlLike("SET state = 'stopped'"), mock.Anything, automationTestId).
		Return(rowsYielding(0), nil)
	mTx.On("Query", mock.Anything, sqlLike("SET state = 'failed'", "automation_id = $1 AND ended_at IS NULL"),
		automationTestId, ErrAutomationRunAbandoned.Error()).
		Run(func(mock.Arguments) { calls.Add(1) }).
		Return(rowsYielding(failed), nil)
	mTx.On("Commit", mock.Anything).Return(nil)
	mTx.On("Rollback", mock.Anything).Return(nil)

	f.mDB.On("Begin", mock.Anything).Return(mTx, nil)

	return &calls
}

func (f *engineFixture) scriptOpenItems() {
	f.mDB.On("Query", mock.Anything, sqlLike("FROM automation_work_items"), mock.Anything).Run(func(mock.Arguments) {
		f.mu.Lock()
		f.lists++
		f.mu.Unlock()
	}).Return(staticRows{}, nil)
}

func (f *engineFixture) scriptCloseRun() {
	// mock.Anything also matches a missing argument, so the fragment is what keeps the
	// abandoned-run sweep from landing here.
	f.mDB.On("Query", mock.Anything, sqlLike("UPDATE automation_runs", "SET state = $2", "WHERE id = $1"), mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			f.mu.Lock()
			defer f.mu.Unlock()

			f.closes = append(f.closes, runClose{
				ctxErr: args.Get(0).(context.Context).Err(),
				runId:  args.String(2),
				state:  args.String(3),
				cause:  args.String(4),
			})
		}).Return(staticRows{next: true}, nil)
}

// scriptMarkStopping records each Stop's mark on a run row.
func (f *engineFixture) scriptMarkStopping() {
	f.mDB.On("Query", mock.Anything, sqlLike("SET stopped_by = NULLIF($2, ''), stopped_at = now()"), mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			f.mu.Lock()
			defer f.mu.Unlock()

			f.marks = append(f.marks, args.String(3))
		}).Return(rowsYielding(1), nil)
}

// scriptCloseStoppedRun answers a stopped close, requeueing requeued items, or failing with err.
func (f *engineFixture) scriptCloseStoppedRun(requeued int, err error) {
	mTx := &mockdb.MockTx{}

	stopped := mTx.On("Query", mock.Anything, sqlLike("SET state = 'stopped'"), mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			f.mu.Lock()
			defer f.mu.Unlock()

			f.stoppedCloses = append(f.stoppedCloses, args.String(4)+":"+args.String(3)+":"+args.String(2))
		})

	if err != nil {
		stopped.Return((*mockdb.MockRows)(nil), err)
	} else {
		mRows := &mockdb.MockRows{}
		mRows.On("Next").Return(true).Once()
		mRows.On("Scan", mock.Anything).Run(func(args mock.Arguments) {
			*(args.Get(0).(*string)) = "run-1"
		}).Return(nil).Once()
		mRows.On("Next").Return(false)
		mRows.On("Err").Return(nil)
		mRows.On("Close").Return()

		stopped.Return(mRows, nil)
	}

	mTx.On("Query", mock.Anything, sqlLike("UPDATE automation_work_items", "SET state = 'pending'"), mock.Anything, mock.Anything).
		Return(rowsYielding(requeued), nil)
	mTx.On("Commit", mock.Anything).Return(nil)
	mTx.On("Rollback", mock.Anything).Return(nil)

	f.mDB.On("Begin", mock.Anything).Return(mTx, nil)
}

// runNow hands the worker a Run now request and waits for its answer.
func (f *engineFixture) runNow(id, startedBy string) automationRunNowReply {
	f.ac.automationWorkerMu.Lock()
	s := f.ac.automationScheduler
	f.ac.automationWorkerMu.Unlock()

	req := &automationRunNowRequest{automationId: id, startedBy: startedBy, reply: make(chan automationRunNowReply, 1)}
	s.runNow <- req

	return <-req.reply
}

func (f *engineFixture) stopsSeen() (marks, stoppedCloses []string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string{}, f.marks...), append([]string{}, f.stoppedCloses...)
}

func (f *engineFixture) openedSeen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string{}, f.opened...)
}

func (f *engineFixture) snapshot() (opens, ticks int, closes []runClose) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.opens, f.ticks, append([]runClose{}, f.closes...)
}

// licenseOAI installs an OAI license; synctest tests call it before the bubble, since licensing leaves a sleeping goroutine that would deadlock one.
func licenseOAI(t *testing.T) {
	t.Helper()
	licensing.Test(licensing.FEAT_OAI, 0, 0, "", "")
	t.Cleanup(licensing.Shutdown)
}

// startAndWake starts the scheduler and runs its first tick now rather than an interval away.
func (f *engineFixture) startAndWake() {
	f.ac.startAutomationScheduler()
	f.ac.wakeAutomationScheduler()
	synctest.Wait()
}

func storedEnabledAutomation(id, params string) *model.Automation {
	automation := storedAutomationWithParams(id, params)
	automation.Enabled = true

	return automation
}

func enabledAutomation(id, kind string) *model.Automation {
	return &model.Automation{
		Auditable:       model.Auditable{Id: id},
		AutomationKind:  kind,
		Agent:           automationTestAgent,
		Enabled:         true,
		IntervalSeconds: 300,
	}
}

// Editing a running automation's params reaches the run through the cancel the engine
// registered, and the row records why the run stopped.
func TestSaveAutomationInterruptsTheRunningRun(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{"limit":10}`))
		// The save also turns the automation off, which marks the row; the params cause still wins.
		f.scriptMarkStopping()

		var mu sync.Mutex
		var causes []error

		f.kind.executeFunc = func(ctx context.Context, run *AutomationRun) error {
			<-ctx.Done()

			mu.Lock()
			causes = append(causes, context.Cause(ctx))
			mu.Unlock()

			// A kind that stops quietly under a params change still leaves a failed row.
			return nil
		}

		f.startAndWake()
		require.True(t, f.ac.isAutomationRunning(automationTestId))

		expectSweep(f.mDB, ErrAutomationParamsChanged, 0)
		require.NoError(t, f.ac.SaveAutomation(automationSaveCtx(), automationWithParams(`{"limit":25}`)))
		synctest.Wait()

		mu.Lock()
		defer mu.Unlock()

		require.NotEmpty(t, causes)
		assert.ErrorIs(t, causes[0], ErrAutomationParamsChanged)

		_, _, closes := f.snapshot()
		require.NotEmpty(t, closes)
		assert.Equal(t, "run-1", closes[0].runId)
		assert.Equal(t, string(model.AutomationRunFailed), closes[0].state)
		assert.Equal(t, ErrAutomationParamsChanged.Error(), closes[0].cause)
	})
}

func TestStartDueAutomationRunsRequiresAStore(t *testing.T) {
	f := newBareEngineFixture(t)
	f.ac.store = nil

	var executed atomic.Bool

	f.kind.executeFunc = func(context.Context, *AutomationRun) error {
		executed.Store(true)

		return nil
	}

	err := f.ac.startDueAutomationRuns(context.Background(), &automationScheduler{ctx: context.Background()}, []*model.Automation{enabledAutomation(automationTestId, "alert_triage")})

	assert.ErrorIs(t, err, ErrNoDatabase)
	assert.False(t, executed.Load())
}

func TestAutomationRunsAreNotPooled(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))

		var pool atomic.Pointer[execpool.Pool]

		f.kind.executeFunc = func(ctx context.Context, run *AutomationRun) error {
			pool.Store(run.Pool)

			return nil
		}

		f.startAndWake()

		require.NotNil(t, pool.Load())
		stats := pool.Load().Stats()
		assert.Zero(t, stats.PeakRunning)
		assert.Zero(t, stats.Running)

		_, _, closes := f.snapshot()
		require.Len(t, closes, 1)
		assert.Equal(t, string(model.AutomationRunSucceeded), closes[0].state)
		assert.Empty(t, closes[0].cause)
	})
}

func TestAutomationDue(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		mutate   func(*model.Automation)
		latest   map[string]time.Time
		expected bool
	}{
		{name: "never run", expected: true},
		{name: "started inside the interval", latest: map[string]time.Time{automationTestId: now.Add(-299 * time.Second)}},
		{name: "started one interval ago", latest: map[string]time.Time{automationTestId: now.Add(-300 * time.Second)}, expected: true},
		{name: "only another automation's history", latest: map[string]time.Time{otherAutomationTestId: now}, expected: true},
		{name: "disabled", mutate: func(a *model.Automation) { a.Enabled = false }},
		{name: "zero interval", mutate: func(a *model.Automation) { a.IntervalSeconds = 0 }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			automation := enabledAutomation(automationTestId, "alert_triage")
			if tt.mutate != nil {
				tt.mutate(automation)
			}

			assert.Equal(t, tt.expected, automationDue(automation, tt.latest, now))
		})
	}
}

func TestStartDueAutomationRunsSkipsQuietly(t *testing.T) {
	due := []*model.Automation{enabledAutomation(automationTestId, "alert_triage")}

	t.Run("run registered locally", func(t *testing.T) {
		f := newBareEngineFixture(t)
		f.scriptTicks()

		release := f.ac.registerAutomationRun(automationTestId, "run-1", func(error) {})
		defer release()

		require.NoError(t, f.ac.startDueAutomationRuns(context.Background(), &automationScheduler{ctx: context.Background()}, due))

		f.mDB.AssertNotCalled(t, "QueryRow", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("unknown kind", func(t *testing.T) {
		f := newBareEngineFixture(t)
		f.scriptTicks()

		require.NoError(t, f.ac.startDueAutomationRuns(context.Background(), &automationScheduler{ctx: context.Background()},
			[]*model.Automation{enabledAutomation(automationTestId, "no_such_kind")}))

		f.mDB.AssertNotCalled(t, "QueryRow", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("disabled agent", func(t *testing.T) {
		f := newBareEngineFixture(t)
		f.scriptTicks()
		f.ac.agents[automationTestAgent] = model.Agent{Name: automationTestAgent}

		require.NoError(t, f.ac.startDueAutomationRuns(context.Background(), &automationScheduler{ctx: context.Background()}, due))

		f.mDB.AssertNotCalled(t, "QueryRow", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestAutomationRunCarriesItsPlumbing(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))
		epoch := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
		f.ac.alertTriageEpoch.Store(epoch.UnixNano())

		var got atomic.Pointer[AutomationRun]

		f.kind.executeFunc = func(ctx context.Context, run *AutomationRun) error {
			got.Store(run)

			return nil
		}

		f.startAndWake()

		run := got.Load()
		require.NotNil(t, run)
		assert.Equal(t, "run-1", run.RunId)
		assert.Equal(t, automationTestId, run.Task.Id)
		assert.Same(t, f.ac.srv, run.Srv)
		assert.Equal(t, f.ac.store, run.Store)
		assert.NotNil(t, run.Pool)
		assert.Empty(t, run.OpenItems)
		assert.True(t, run.AlertTriageEpoch.Equal(epoch))

		f.mu.Lock()
		defer f.mu.Unlock()
		assert.Equal(t, 1, f.lists, "open items are read for the run")
	})
}

func TestAutomationRunPanicClosesFailedAndWorkerSurvives(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))

		f.kind.executeFunc = func(context.Context, *AutomationRun) error { panic("boom") }

		f.startAndWake()

		_, _, closes := f.snapshot()
		require.Len(t, closes, 1)
		assert.Equal(t, string(model.AutomationRunFailed), closes[0].state)
		assert.Contains(t, closes[0].cause, "panicked")
		assert.Contains(t, closes[0].cause, "boom")
		assert.False(t, f.ac.isAutomationRunning(automationTestId))

		f.ac.wakeAutomationScheduler()
		synctest.Wait()

		opens, ticks, _ := f.snapshot()
		assert.Equal(t, 2, ticks)
		assert.Equal(t, 2, opens)
	})
}

func TestAutomationRunClosesWithADetachedContext(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))

		f.kind.executeFunc = func(ctx context.Context, _ *AutomationRun) error {
			<-ctx.Done()

			return ctx.Err()
		}

		f.startAndWake()
		f.ac.interruptAutomationRun(automationTestId)
		synctest.Wait()

		_, _, closes := f.snapshot()
		require.Len(t, closes, 1)
		assert.NoError(t, closes[0].ctxErr)
		assert.Equal(t, string(model.AutomationRunFailed), closes[0].state)
		assert.Equal(t, ErrAutomationParamsChanged.Error(), closes[0].cause)
	})
}

func TestAutomationConfigChangeWakes(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t)

		f.ac.startAutomationScheduler()
		synctest.Wait()

		_, ticks, _ := f.snapshot()
		assert.Zero(t, ticks, "the first tick waits an interval")

		f.ac.OnConfigSettingUpdated(context.Background(), &model.Setting{Id: ConfigSettingAutomations}, false)
		synctest.Wait()

		_, ticks, _ = f.snapshot()
		assert.Equal(t, 1, ticks, "a config change ticks now")
		assert.EqualValues(t, 1, f.cfg.reads.Load())

		time.Sleep(time.Hour)
		synctest.Wait()
		time.Sleep(time.Hour)
		synctest.Wait()

		_, ticks, _ = f.snapshot()
		assert.Equal(t, 3, ticks)
		assert.EqualValues(t, 3, f.cfg.reads.Load(), "every tick reads the stored set")
	})
}

// A definition added outside SOC raises no callback; the next tick's read is what finds it.
func TestEveryTickReadsTheStoredAutomations(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t)

		f.ac.startAutomationScheduler()
		synctest.Wait()

		f.cfg.replace(automationsSetting(t, storedEnabledAutomation(automationTestId, `{}`)))

		time.Sleep(time.Hour)
		synctest.Wait()

		opens, _, _ := f.snapshot()
		assert.Equal(t, 1, opens)
		assert.EqualValues(t, 1, f.cfg.reads.Load())
	})
}

func TestTickStartsNothingWithoutAnOAILicense(t *testing.T) {
	licensing.Test(licensing.FEAT_NTF, 0, 0, "", "")
	t.Cleanup(licensing.Shutdown)

	f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))
	ctx, h := capturedLogger()
	s := &automationScheduler{ctx: ctx}

	f.ac.automationTick(s)
	f.ac.automationTick(s)

	opens, ticks, _ := f.snapshot()
	assert.Zero(t, opens)
	assert.Zero(t, ticks)
	assert.Equal(t, []string{"no active license with OAI enabled; automations will not start"}, logMessagesAt(h, log.WarnLevel))
}

func TestTickResumesOnceOAIIsLicensed(t *testing.T) {
	licenseOAI(t)

	f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))
	ctx, h := capturedLogger()
	s := &automationScheduler{ctx: ctx, license: oaiLicenseGate{unlicensed: true}}

	f.ac.automationTick(s)
	f.ac.automationRunsWg.Wait()

	opens, _, _ := f.snapshot()
	assert.Equal(t, 1, opens)
	assert.False(t, s.license.unlicensed)
	assert.Contains(t, logMessagesAt(h, log.InfoLevel), "active license with OAI enabled; automations will start")
}

func TestALapsedLicenseStopsNewAutomationRuns(t *testing.T) {
	licenseOAI(t)

	f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))
	s := &automationScheduler{ctx: context.Background()}

	f.ac.automationTick(s)
	f.ac.automationRunsWg.Wait()

	licensing.Shutdown()
	f.ac.automationTick(s)

	opens, ticks, _ := f.snapshot()
	assert.Equal(t, 1, opens)
	assert.Equal(t, 1, ticks)
}

// A save that lands while the tick is reading would otherwise open a run on the definitions
// read before it; the tick leaves the open to the tick the save woke.
func TestASaveDuringTheTickReadDefersTheOpen(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newBareEngineFixture(t, storedEnabledAutomation(automationTestId, `{"limit":10}`))

		release := make(chan struct{})

		f.mDB.On("Query", mock.Anything, sqlLike("FROM unnest"), mock.Anything).
			Run(func(mock.Arguments) { <-release }).Return(staticRows{}, nil).Once()
		f.scriptTicks()
		f.scriptOpenRun()
		f.scriptOpenItems()
		f.scriptCloseRun()

		var params atomic.Pointer[json.RawMessage]

		f.kind.executeFunc = func(_ context.Context, run *AutomationRun) error {
			params.Store(&run.Task.Params)

			return nil
		}

		f.startAndWake()

		// The fake store only records writes; the next read has to return this one.
		f.cfg.onUpdate = func() { f.cfg.settings = f.cfg.updates[len(f.cfg.updates)-1:] }

		edit := automationWithParams(`{"limit":25}`)
		edit.Enabled = true

		expectSweep(f.mDB, ErrAutomationParamsChanged, 0)
		require.NoError(t, f.ac.SaveAutomation(automationSaveCtx(), edit))

		close(release)
		synctest.Wait()

		opens, _, _ := f.snapshot()
		assert.Equal(t, 1, opens, "the read the save raced opens nothing; the wake it sent does")
		require.NotNil(t, params.Load())
		assert.JSONEq(t, `{"limit":25}`, string(*params.Load()))
	})
}

// A row the in-flight index protects but no run here owns is one an open lost the result of or
// a close could not end; closing it lets the open go ahead at once, before a restart.
func TestAnAbandonedRunIsClosedAndTheOpenRetried(t *testing.T) {
	licenseOAI(t)

	cases := []struct {
		name  string
		start func(t *testing.T, f *engineFixture)
	}{
		{name: "a tick", start: func(t *testing.T, f *engineFixture) { f.startAndWake() }},
		{name: "run now", start: func(t *testing.T, f *engineFixture) {
			f.ac.startAutomationScheduler()
			reply := f.runNow(automationTestId, "user-1")
			require.NoError(t, reply.err)
			assert.Equal(t, "run-1", reply.run.Id)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newBareEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))
				f.scriptTicks()
				f.scriptOpenRunInFlight().Once()
				f.scriptOpenRun()
				f.scriptOpenItems()
				f.scriptCloseRun()
				failed := f.scriptCloseAbandonedRun(1)

				tc.start(t, f)

				opens, _, _ := f.snapshot()
				assert.Equal(t, 1, opens)
				assert.EqualValues(t, 1, failed.Load())
			})
		})
	}
}

func TestCloseAbandonedAutomationRunLogsEachKindOfClose(t *testing.T) {
	cases := []struct {
		name   string
		script func(f *engineFixture)
		want   int
		level  log.Level
		fields log.Fields
	}{
		{name: "closed", script: func(f *engineFixture) { f.scriptCloseAbandonedRun(2) }, want: 2, level: log.WarnLevel,
			fields: log.Fields{"abandonedRunsStopped": 0, "abandonedRunsFailed": 2}},
		{name: "the close fails", script: func(f *engineFixture) {
			f.mDB.On("Begin", mock.Anything).Return((*mockdb.MockTx)(nil), errors.New("connection reset"))
		}, want: 0, level: log.WarnLevel, fields: log.Fields{"error": "database: begin transaction: connection reset"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newBareEngineFixture(t)
			tc.script(f)
			ctx, h := capturedLogger()

			logger := log.FromContext(ctx).WithField("automationId", automationTestId)
			assert.Equal(t, tc.want, f.ac.closeAbandonedAutomationRun(ctx, logger, automationTestId))

			require.Len(t, h.Entries, 1)
			assert.Equal(t, tc.level, h.Entries[0].Level)
			for key, value := range tc.fields {
				assert.Equal(t, fmt.Sprint(value), fmt.Sprint(h.Entries[0].Fields[key]), key)
			}
		})
	}
}

func TestAlertTriageEpochHotReload(t *testing.T) {
	f := newBareEngineFixture(t)
	initial := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	f.ac.alertTriageDefaultEpoch = initial
	f.ac.alertTriageEpoch.Store(initial.UnixNano())

	f.ac.reloadAlertTriageEpoch(context.Background())
	assert.True(t, f.ac.getAlertTriageEpoch().Equal(initial), "an absent setting is the Init value")

	epoch := &model.Setting{Id: ConfigSettingAlertTriageEpoch, Value: " 2026-10-01T06:00:00-06:00 "}
	f.cfg.settings = append(f.cfg.settings, epoch)

	f.ac.OnConfigSettingUpdated(context.Background(), epoch, false)
	assert.True(t, f.ac.getAlertTriageEpoch().Equal(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)))
	assert.Equal(t, "2026-10-01T12:00:00Z", f.ac.srv.Config.ClientParams.AssistantParams.AlertTriageEpoch, "the Agent Studio sees it in UTC")

	epoch.Value = "yesterday"
	f.ac.OnConfigSettingUpdated(context.Background(), epoch, false)
	assert.True(t, f.ac.getAlertTriageEpoch().Equal(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)), "a rejected value keeps the current one")

	f.cfg.settings = f.cfg.settings[:len(f.cfg.settings)-1]
	f.ac.OnConfigSettingUpdated(context.Background(), epoch, true)
	assert.True(t, f.ac.getAlertTriageEpoch().Equal(initial), "a removed setting restores the Init value")
}

func TestAutomationTurnTimeoutHotReload(t *testing.T) {
	f := newBareEngineFixture(t)
	f.ac.automationDefaultTurnTimeout = 5 * time.Minute
	f.ac.automationTurnTimeout.Store(int64(5 * time.Minute))

	f.ac.reloadAutomationTurnTimeout(context.Background())
	assert.Equal(t, 5*time.Minute, f.ac.getAutomationTurnTimeout(), "an absent setting is the Init value")

	timeout := &model.Setting{Id: ConfigSettingAutomationTurnTimeout, Value: " 120 "}
	f.cfg.settings = append(f.cfg.settings, timeout)

	f.ac.OnConfigSettingUpdated(context.Background(), timeout, false)
	assert.Equal(t, 2*time.Minute, f.ac.getAutomationTurnTimeout())
	assert.Equal(t, 120, f.ac.srv.Config.ClientParams.AssistantParams.AutomationTurnTimeoutSeconds)

	for _, bad := range []string{"-1", "soon"} {
		timeout.Value = bad
		f.ac.OnConfigSettingUpdated(context.Background(), timeout, false)
		assert.Equal(t, 2*time.Minute, f.ac.getAutomationTurnTimeout(), "a rejected value keeps the current one")
	}

	timeout.Value = "0"
	f.ac.OnConfigSettingUpdated(context.Background(), timeout, false)
	assert.Equal(t, time.Duration(0), f.ac.getAutomationTurnTimeout(), "0 disables the timeout")

	f.cfg.settings = f.cfg.settings[:len(f.cfg.settings)-1]
	f.ac.OnConfigSettingUpdated(context.Background(), timeout, true)
	assert.Equal(t, 5*time.Minute, f.ac.getAutomationTurnTimeout(), "a removed setting restores the Init value")
	assert.Equal(t, 300, f.ac.srv.Config.ClientParams.AssistantParams.AutomationTurnTimeoutSeconds)
}

// Start pulls every hot-reloadable automation setting from the Configstore, so a value saved
// before a restart outlives it.
func TestStartReloadsAutomationSettings(t *testing.T) {
	f := newBareEngineFixture(t)
	// Without a store, Start skips the orphan sweep and the scheduler.
	f.ac.store = nil
	f.ac.automationDefaultTurnTimeout = 5 * time.Minute
	f.ac.automationTurnTimeout.Store(int64(5 * time.Minute))
	f.ac.alertTriageDefaultEpoch = time.Date(2026, 9, 24, 0, 0, 0, 0, time.UTC)
	f.ac.alertTriageEpoch.Store(f.ac.alertTriageDefaultEpoch.UnixNano())

	epoch := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	f.cfg.settings = append(f.cfg.settings,
		&model.Setting{Id: ConfigSettingAutomationTickInterval, Value: "120"},
		&model.Setting{Id: ConfigSettingAlertTriageEpoch, Value: epoch.Format(time.RFC3339)},
		&model.Setting{Id: ConfigSettingAutomationTurnTimeout, Value: "45"},
	)

	require.NoError(t, f.ac.Start())

	assert.Equal(t, 2*time.Minute, f.ac.getAutomationTickInterval())
	assert.True(t, f.ac.getAlertTriageEpoch().Equal(epoch))
	assert.Equal(t, 45*time.Second, f.ac.getAutomationTurnTimeout())

	params := f.ac.srv.Config.ClientParams.AssistantParams
	assert.Equal(t, 120, params.AutomationTickIntervalSeconds)
	assert.Equal(t, epoch.Format(time.RFC3339), params.AlertTriageEpoch)
	assert.Equal(t, 45, params.AutomationTurnTimeoutSeconds)
}

func TestAutomationTickIntervalHotReload(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t)

		f.ac.reloadAutomationTickInterval(context.Background())
		assert.Equal(t, time.Hour, f.ac.getAutomationTickInterval(), "an absent setting is the Init value")

		tick := &model.Setting{Id: ConfigSettingAutomationTickInterval, Value: "60"}
		f.cfg.settings = append(f.cfg.settings, tick)

		f.ac.startAutomationScheduler()
		synctest.Wait()

		f.ac.OnConfigSettingUpdated(context.Background(), tick, false)
		synctest.Wait()

		assert.Equal(t, time.Minute, f.ac.getAutomationTickInterval())
		assert.Equal(t, 60, f.ac.srv.Config.ClientParams.AssistantParams.AutomationTickIntervalSeconds)
		_, ticks, _ := f.snapshot()
		assert.Equal(t, 1, ticks, "a changed interval ticks now")

		time.Sleep(time.Minute)
		synctest.Wait()

		_, ticks, _ = f.snapshot()
		assert.Equal(t, 2, ticks, "the ticker re-armed on the new interval")

		tick.Value = "0"
		f.ac.OnConfigSettingUpdated(context.Background(), tick, false)
		synctest.Wait()

		assert.Equal(t, time.Minute, f.ac.getAutomationTickInterval())
		_, ticks, _ = f.snapshot()
		assert.Equal(t, 2, ticks, "a rejected value neither re-arms nor ticks")

		f.cfg.settings = f.cfg.settings[:len(f.cfg.settings)-1]
		f.ac.OnConfigSettingUpdated(context.Background(), tick, true)
		synctest.Wait()

		assert.Equal(t, time.Hour, f.ac.getAutomationTickInterval(), "a removed setting restores the Init value")
		assert.Equal(t, 3600, f.ac.srv.Config.ClientParams.AssistantParams.AutomationTickIntervalSeconds)
		_, ticks, _ = f.snapshot()
		assert.Equal(t, 3, ticks, "the restored interval ticks now")
	})
}

func TestStopCancelsRunsAndShutsDownThePool(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))

		f.kind.executeFunc = func(ctx context.Context, _ *AutomationRun) error {
			<-ctx.Done()

			return context.Cause(ctx)
		}

		f.startAndWake()
		require.True(t, f.ac.isAutomationRunning(automationTestId))

		pool := f.ac.execPool
		require.NoError(t, f.ac.Stop())

		_, _, closes := f.snapshot()
		assert.Empty(t, closes, "a stopped run leaves its row for the next start's reconcile")
		assert.False(t, f.ac.isAutomationRunning(automationTestId))

		_, err := pool.Submit(execpool.Job{Run: func(context.Context) error { return nil }})
		assert.ErrorIs(t, err, execpool.ErrShutdown)
		assert.Nil(t, f.ac.automationScheduler)
	})
}

// A kind that ignores its context holds Stop for the budget and no longer.
func TestStopIsBoundedWhenARunIgnoresCancellation(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))

		release := make(chan struct{})
		f.kind.executeFunc = func(context.Context, *AutomationRun) error {
			<-release

			return nil
		}

		f.startAndWake()
		require.True(t, f.ac.isAutomationRunning(automationTestId))

		start := time.Now()
		require.NoError(t, f.ac.Stop())
		assert.Equal(t, AUTOMATION_STOP_TIMEOUT, time.Since(start))
		assert.Nil(t, f.ac.automationScheduler)

		close(release)
		synctest.Wait()

		_, _, closes := f.snapshot()
		assert.Empty(t, closes, "a run that finishes after the stop still writes nothing")
		assert.False(t, f.ac.isAutomationRunning(automationTestId))
	})
}

// Pool work queued or submitted at stop fails without starting, and nothing is requeued.
func TestStopFailsQueuedWorkWithoutWriting(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))
		f.ac.automationMaxConcurrentItems = 1
		f.ac.execPool = f.ac.newExecPool()

		store := &claimingStore{}
		var second *execpool.Handle
		var secondRan, thirdRan atomic.Bool
		var third atomic.Pointer[execpool.Handle]

		f.kind.executeFunc = func(ctx context.Context, run *AutomationRun) error {
			store.AutomationStore = run.Store
			run.Store = store

			first, err := run.Submit(ctx, "Hunter", &model.AutomationWorkItem{Id: "item-1"}, func(ctx context.Context, _ *model.AutomationWorkItem) error {
				<-ctx.Done()

				return context.Cause(ctx)
			})
			assert.NoError(t, err)

			second, err = run.Submit(ctx, "Hunter", &model.AutomationWorkItem{Id: "item-2"}, func(context.Context, *model.AutomationWorkItem) error {
				secondRan.Store(true)

				return nil
			})
			assert.NoError(t, err)

			awaitErr := run.Await([]*execpool.Handle{first, second})

			handle, err := run.Submit(ctx, "Hunter", &model.AutomationWorkItem{Id: "item-3"}, func(context.Context, *model.AutomationWorkItem) error {
				thirdRan.Store(true)

				return nil
			})
			assert.NoError(t, err)
			third.Store(handle)

			return awaitErr
		}

		f.startAndWake()
		require.True(t, f.ac.isAutomationRunning(automationTestId))
		assert.Equal(t, execpool.KeyStats{Running: 1, Queued: 1}, f.ac.execPool.Stats().Keys["Hunter"])

		require.NoError(t, f.ac.Stop())

		require.NotNil(t, second)
		assert.ErrorIs(t, second.Err(), ErrAutomationSchedulerStopped)
		assert.False(t, secondRan.Load(), "queued work is failed, not run to observe the cancellation")
		require.NotNil(t, third.Load())
		<-third.Load().Done()
		assert.ErrorIs(t, third.Load().Err(), ErrAutomationSchedulerStopped)
		assert.False(t, thirdRan.Load())
		assert.Empty(t, store.requeued, "work failed at shutdown is not requeued")

		_, _, closes := f.snapshot()
		assert.Empty(t, closes)
	})
}

func TestAutomationSchedulerLifecycle(t *testing.T) {
	t.Run("start is idempotent and stop repeats safely", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newEngineFixture(t)

			f.ac.startAutomationScheduler()
			running := f.ac.automationScheduler
			require.NotNil(t, running)

			f.ac.startAutomationScheduler()
			assert.Same(t, running, f.ac.automationScheduler)

			f.ac.stopAutomationScheduler(t.Context())
			assert.Nil(t, f.ac.automationScheduler)
			assert.NotPanics(t, func() { f.ac.stopAutomationScheduler(t.Context()) })
		})
	})

	t.Run("runs on airgapped grids", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newEngineFixture(t)
			f.ac.srv.Config.AirgapEnabled = true

			f.ac.startAutomationScheduler()
			assert.NotNil(t, f.ac.automationScheduler)

			f.ac.stopAutomationScheduler(t.Context())
		})
	})

	t.Run("stays idle where nothing could run", func(t *testing.T) {
		tests := []struct {
			name  string
			setup func(*engineFixture)
		}{
			{"not agentic", func(f *engineFixture) { f.ac.isAgentic = false }},
			{"no database", func(f *engineFixture) { f.ac.store = nil }},
			{"no tick interval", func(f *engineFixture) { f.ac.automationTickInterval.Store(0) }},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				f := newBareEngineFixture(t)
				tt.setup(f)

				f.ac.startAutomationScheduler()

				assert.Nil(t, f.ac.automationScheduler)
			})
		}
	})

	t.Run("zero value coordinator", func(t *testing.T) {
		assert.NotPanics(t, func() { (&AssistantCoordinator{}).stopAutomationScheduler(t.Context()) })
	})
}

func TestAgentConcurrencyLimit(t *testing.T) {
	ac := &AssistantCoordinator{}
	assert.Zero(t, ac.agentConcurrencyLimit("Hunter"), "no agents loaded")

	ac.agents = map[string]model.Agent{"Hunter": {MaxConcurrentInstances: 2}}
	assert.Equal(t, 2, ac.agentConcurrencyLimit("Hunter"))
	assert.Zero(t, ac.agentConcurrencyLimit("Unknown"))
}

// A save or delete wakes the scheduler itself rather than relying on the config callback.
func TestSaveAndDeleteAutomationWakeTheScheduler(t *testing.T) {
	cfg := &automationConfigstore{}
	cfg.settings = []*model.Setting{automationsSetting(t, storedAutomation(automationTestId, "Nightly"))}

	ac := automationCoordinator(cfg)
	ac.automationScheduler = &automationScheduler{wake: make(chan struct{}, 1)}

	woke := func() bool {
		defer ac.automationsDirty.Store(false)

		select {
		case <-ac.automationScheduler.wake:
			return ac.automationsDirty.Load()
		default:
			return false
		}
	}

	edit := validAutomation()
	edit.Id = automationTestId
	require.NoError(t, ac.SaveAutomation(automationSaveCtx(), edit))
	assert.True(t, woke(), "edit")

	require.NoError(t, ac.SaveAutomation(automationSaveCtx(), validAutomation()))
	assert.True(t, woke(), "create")

	require.NoError(t, ac.DeleteAutomation(automationSaveCtx(), automationTestId))
	assert.True(t, woke(), "delete")
}

func TestAssistantCoordinator_Init_AutomationEngineConfig(t *testing.T) {
	newAC := func() *AssistantCoordinator {
		return NewAssistantCoordinator(&server.Server{
			Context: context.Background(),
			Config:  &config.ServerConfig{ClientParams: model.ClientParameters{AssistantParams: model.AssistantParameters{}}},
		})
	}

	ac := newAC()
	require.NoError(t, ac.Init(module.ModuleConfig{}))
	assert.Equal(t, DEFAULT_AUTOMATION_TICK_INTERVAL_SECONDS*time.Second, ac.getAutomationTickInterval())
	assert.Equal(t, DEFAULT_AUTOMATION_MAX_CONCURRENT_ITEMS, ac.automationMaxConcurrentItems)
	assert.Equal(t, DEFAULT_AUTOMATION_MAX_QUEUED_ITEMS, ac.automationMaxQueuedItems)
	assert.True(t, ac.getAlertTriageEpoch().Equal(DEFAULT_ALERT_TRIAGE_EPOCH))
	assert.Equal(t, BuiltinAlertTriageAutomationId, ac.srv.Config.ClientParams.AssistantParams.AlertTriageAutomationId)

	ac = newAC()
	require.NoError(t, ac.Init(module.ModuleConfig{
		"automationSettings": map[string]any{
			"tickIntervalSeconds": float64(15),
			"maxConcurrentItems":  float64(2),
			"maxQueuedItems":      float64(-5),
			"alertTriageEpoch":    "2026-08-01T00:00:00Z",
		},
	}))
	assert.Equal(t, 15*time.Second, ac.getAutomationTickInterval())
	assert.Equal(t, 15*time.Second, ac.automationDefaultTickInterval)
	assert.Equal(t, 2, ac.automationMaxConcurrentItems)
	assert.Zero(t, ac.automationMaxQueuedItems, "negative clamps to unlimited")
	assert.True(t, ac.getAlertTriageEpoch().Equal(time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)))
	assert.True(t, ac.alertTriageDefaultEpoch.Equal(ac.getAlertTriageEpoch()))

	// A non-positive tick only matters where the scheduler would run.
	ac = newAC()
	require.NoError(t, ac.Init(module.ModuleConfig{"automationSettings": map[string]any{"tickIntervalSeconds": float64(0)}}))

	ac = newAC()
	require.NoError(t, ac.Init(module.ModuleConfig{"automationSettings": map[string]any{"alertTriageEpoch": "yesterday"}}))
	assert.True(t, ac.getAlertTriageEpoch().Equal(DEFAULT_ALERT_TRIAGE_EPOCH), "an unusable epoch falls back to the default")

	stubEmbeddedSystemPrompt(t)
	ac, _ = newAgenticTestCoordinator()
	assert.ErrorContains(t, ac.Init(module.ModuleConfig{"agentic": true, "automationSettings": map[string]any{"tickIntervalSeconds": float64(0)}}),
		"automationSettings.tickIntervalSeconds")

	ac, _ = newAgenticTestCoordinator()
	assert.ErrorContains(t, ac.Init(module.ModuleConfig{"agentic": true, "automationSettings": map[string]any{"alertTriageEpoch": "yesterday"}}), "automationSettings.alertTriageEpoch")
}

// The due query blocks until its context ends, so the tick's deadline is what frees the worker;
// a config write is not held up meanwhile.
func TestAutomationTickIsBoundedByTheInterval(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newBareEngineFixture(t)

		var cause error

		f.mDB.On("Query", mock.Anything, sqlLike("FROM unnest"), mock.Anything).Run(func(args mock.Arguments) {
			ctx := args.Get(0).(context.Context)
			<-ctx.Done()
			cause = ctx.Err()
		}).Return(staticRows{}, nil).Once()
		f.scriptTicks()

		f.startAndWake()
		require.True(t, f.ac.configWriteMu.TryLock(), "a stuck read does not hold configWriteMu")
		f.ac.configWriteMu.Unlock()

		time.Sleep(time.Hour)
		synctest.Wait()

		assert.ErrorIs(t, cause, context.DeadlineExceeded)
	})
}

// A definition removed outside SOC never passes through DeleteAutomation, so the tick's sweep
// of work outside the live set is what drops its queued work.
func TestTickSweepsAutomationsRemovedFromConfig(t *testing.T) {
	licenseOAI(t)

	remove := func(t *testing.T, f *engineFixture) {
		f.cfg.replace(automationsSetting(t, storedEnabledAutomation(otherAutomationTestId, `{}`)))
		f.ac.OnConfigSettingUpdated(context.Background(), &model.Setting{Id: ConfigSettingAutomations}, false)
		synctest.Wait()
	}

	stored := func() []*model.Automation {
		return []*model.Automation{
			storedEnabledAutomation(automationTestId, `{}`),
			storedEnabledAutomation(otherAutomationTestId, `{}`),
		}
	}

	t.Run("the removed automation leaves the live set", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newEngineFixture(t, stored()...)
			f.startAndWake()

			sweeps := f.sweepsSeen()
			require.Len(t, sweeps, 1)
			assert.ElementsMatch(t, []string{automationTestId, otherAutomationTestId}, sweeps[0])

			remove(t, f)

			sweeps = f.sweepsSeen()
			require.Len(t, sweeps, 2)
			assert.Equal(t, []string{otherAutomationTestId}, sweeps[1])

			time.Sleep(time.Hour)
			synctest.Wait()

			opens, _, _ := f.snapshot()
			assert.Equal(t, 4, opens, "only the remaining automation runs again")
		})
	})

	t.Run("a failed sweep skips the tick and retries", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newBareEngineFixture(t, stored()...)

			afterRemoval := mock.MatchedBy(func(ids []string) bool { return len(ids) == 1 })
			f.mDB.On("Query", mock.Anything, orphanSweepSQL, afterRemoval, ErrAutomationDeleted.Error()).
				Return(rowsYielding(0), errors.New("db down")).Once()

			f.scriptTicks()
			f.scriptOpenRun()
			f.scriptOpenItems()
			f.scriptCloseRun()

			f.startAndWake()

			opens, _, _ := f.snapshot()
			require.Equal(t, 2, opens)

			remove(t, f)

			opens, _, _ = f.snapshot()
			assert.Equal(t, 2, opens, "the tick that could not sweep starts nothing")
			assert.Len(t, f.sweepsSeen(), 1, "the failed sweep is not the scripted success")

			time.Sleep(time.Hour)
			synctest.Wait()

			opens, _, _ = f.snapshot()
			assert.Equal(t, 3, opens, "the next tick sweeps and runs the remaining automation")
			assert.Equal(t, []string{otherAutomationTestId}, f.sweepsSeen()[1])
		})
	})

	// A malformed entry is indistinguishable from a removed one, so the sweep waits for it to
	// be readable again rather than dropping its work as deleted.
	t.Run("an unreadable automation holds the sweep", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newEngineFixture(t)
			f.cfg.replace(rawAutomationsSetting(
				automationJSON(t, storedEnabledAutomation(automationTestId, `{}`)),
				`{"id":"`+otherAutomationTestId+`","intervalSeconds":"not a number"}`,
			))
			f.startAndWake()

			assert.Empty(t, f.sweepsSeen())

			opens, _, _ := f.snapshot()
			assert.Equal(t, 1, opens, "the readable automation still runs")
		})
	})
}

// claimingStore hands out scripted items oldest first and records what comes back.
type claimingStore struct {
	AutomationStore

	items    []*model.AutomationWorkItem
	claimErr error
	requeued []string

	failRunErr error
	failedRuns []string
}

// FailAutomationWorkItemRun returns a pending copy with the holding run recorded as failed.
func (s *claimingStore) FailAutomationWorkItemRun(_ context.Context, itemId, cause string) (*model.AutomationWorkItem, error) {
	s.failedRuns = append(s.failedRuns, itemId+": "+cause)

	if s.failRunErr != nil {
		return nil, s.failRunErr
	}

	for _, item := range s.items {
		if item.Id == itemId {
			reset := *item
			reset.State = model.AutomationWorkItemPending
			reset.FailedRunIds = append(slices.Clone(item.FailedRunIds), item.RunId)

			return &reset, nil
		}
	}

	return nil, database.ErrAutomationWorkItemNotFound
}

func (s *claimingStore) ClaimNextAutomationWorkItem(ctx context.Context, automationId, runId string, _ int) (*model.AutomationWorkItem, error) {
	if s.claimErr != nil || len(s.items) == 0 {
		return nil, s.claimErr
	}

	item := s.items[0]
	s.items = s.items[1:]
	item.RunId = runId
	item.State = model.AutomationWorkItemRunning

	return item, nil
}

func (s *claimingStore) RequeueAutomationWorkItem(ctx context.Context, itemId, cause string) error {
	s.requeued = append(s.requeued, itemId+": "+cause)

	return nil
}

func claimingRun(t *testing.T, store *claimingStore, cfg execpool.Config) *AutomationRun {
	t.Helper()

	pool := execpool.New(context.Background(), cfg)
	t.Cleanup(func() { _ = pool.Shutdown(context.Background()) })

	return &AutomationRun{
		Task:  enabledAutomation(automationTestId, "alert_triage"),
		RunId: "run-1",
		Store: store,
		Pool:  pool,
	}
}

func TestClaimAndSubmitDedupesOnTheClaimedItem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &claimingStore{items: []*model.AutomationWorkItem{{Id: "item-old"}, {Id: "item-new"}}}
		run := claimingRun(t, store, execpool.Config{Name: "test", KeyLimitFunc: func(string) int { return 1 }})

		release := make(chan struct{})
		var worked atomic.Pointer[model.AutomationWorkItem]

		item, handle, err := run.ClaimAndSubmit(context.Background(), "Hunter", 3, func(ctx context.Context, item *model.AutomationWorkItem) error {
			worked.Store(item)
			<-release

			return nil
		})
		require.NoError(t, err)
		require.NotNil(t, handle)
		assert.Equal(t, "item-old", item.Id, "the oldest pending item is taken first")
		assert.Equal(t, "run-1", item.RunId)

		synctest.Wait()
		assert.Same(t, item, worked.Load(), "the job works the item it was built from")
		assert.Equal(t, execpool.KeyStats{Running: 1}, run.Pool.Stats().Keys["Hunter"])

		_, err = run.Pool.Submit(execpool.Job{Key: "Hunter", DedupeKey: item.Id, Run: func(context.Context) error { return nil }})
		assert.ErrorIs(t, err, execpool.ErrDuplicate, "the dedupe key is the claimed item's id")

		next, _, err := run.ClaimAndSubmit(context.Background(), "Hunter", 3, func(context.Context, *model.AutomationWorkItem) error { return nil })
		require.NoError(t, err)
		assert.Equal(t, "item-new", next.Id)
		assert.Equal(t, execpool.KeyStats{Running: 1, Queued: 1}, run.Pool.Stats().Keys["Hunter"])

		close(release)
		require.NoError(t, handle.Wait(context.Background()))
		assert.Empty(t, store.requeued)
	})
}

func TestClaimAndSubmitWithNothingPending(t *testing.T) {
	store := &claimingStore{}
	run := claimingRun(t, store, execpool.Config{Name: "test"})

	item, handle, err := run.ClaimAndSubmit(context.Background(), "Hunter", 3, func(context.Context, *model.AutomationWorkItem) error { return nil })

	assert.NoError(t, err)
	assert.Nil(t, item)
	assert.Nil(t, handle)
	assert.Zero(t, run.Pool.Stats().Queued)
}

func TestClaimAndSubmitReportsClaimErrors(t *testing.T) {
	store := &claimingStore{claimErr: errors.New("postgres is down")}
	run := claimingRun(t, store, execpool.Config{Name: "test"})

	_, _, err := run.ClaimAndSubmit(context.Background(), "Hunter", 3, func(context.Context, *model.AutomationWorkItem) error { return nil })

	assert.EqualError(t, err, "postgres is down")
}

// A claim the pool refuses would otherwise sit running with nothing running it.
func TestClaimAndSubmitRequeuesWhatThePoolRefuses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &claimingStore{items: []*model.AutomationWorkItem{{Id: "item-1"}, {Id: "item-2"}, {Id: "item-3"}}}
		run := claimingRun(t, store, execpool.Config{Name: "test", MaxConcurrent: 1, MaxQueueDepth: 1})

		release := make(chan struct{})
		block := func(context.Context, *model.AutomationWorkItem) error {
			<-release

			return nil
		}

		_, first, err := run.ClaimAndSubmit(context.Background(), "Hunter", 3, block)
		require.NoError(t, err)
		_, _, err = run.ClaimAndSubmit(context.Background(), "Hunter", 3, block)
		require.NoError(t, err)

		item, handle, err := run.ClaimAndSubmit(context.Background(), "Hunter", 3, block)

		assert.ErrorIs(t, err, execpool.ErrQueueFull)
		assert.Nil(t, handle)
		require.NotNil(t, item)
		assert.Equal(t, []string{"item-3: " + execpool.ErrQueueFull.Error()}, store.requeued)

		close(release)
		require.NoError(t, first.Wait(context.Background()))
	})
}

// The job that holds a duplicate is still running it; a requeue would reset that claim under it.
func TestSubmitDoesNotRequeueADuplicate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &claimingStore{}
		run := claimingRun(t, store, execpool.Config{Name: "test"})
		item := &model.AutomationWorkItem{Id: "item-1"}

		release := make(chan struct{})
		block := func(context.Context, *model.AutomationWorkItem) error {
			<-release

			return nil
		}

		handle, err := run.Submit(context.Background(), "Hunter", item, block)
		require.NoError(t, err)

		dup, err := run.Submit(context.Background(), "Hunter", item, block)

		assert.ErrorIs(t, err, execpool.ErrDuplicate)
		assert.Nil(t, dup)
		assert.Empty(t, store.requeued)

		close(release)
		require.NoError(t, handle.Wait(context.Background()))
	})
}

// capturedLogger returns a context whose logger records into the handler, and the fields of
// the last line logged through it: an entry's fields are only merged when a line is emitted.
func capturedLogger() (context.Context, *memory.Handler) {
	h := memory.New()

	return log.NewContext(context.Background(), &log.Logger{Handler: h, Level: log.DebugLevel}), h
}

func lastLoggedFields(h *memory.Handler) log.Fields {
	if len(h.Entries) == 0 {
		return nil
	}

	return h.Entries[len(h.Entries)-1].Fields
}

func TestAutomationRunContextCarriesItsLogger(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))
		ctx, h := capturedLogger()
		f.ac.srv.Context = ctx

		f.kind.executeFunc = func(ctx context.Context, _ *AutomationRun) error {
			log.FromContext(ctx).Info("probe")

			return nil
		}

		f.startAndWake()

		var probe log.Fields
		for _, entry := range h.Entries {
			if entry.Message == "probe" {
				probe = entry.Fields
			}
		}

		require.NotNil(t, probe)
		assert.Equal(t, automationTestId, probe["automationId"])
		assert.Equal(t, "run-1", probe["automationRunId"])
	})
}

// A run executes under the server context, whatever the automation's creator.
func TestAutomationRunContextCarriesTheServerRequestor(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))
		f.ac.srv.Context = context.WithValue(context.Background(), web.ContextKeyRequestorId, server.SYSTEM_ID)

		var seen any
		f.kind.executeFunc = func(ctx context.Context, _ *AutomationRun) error {
			seen = ctx.Value(web.ContextKeyRequestorId)

			return nil
		}

		f.startAndWake()

		assert.Equal(t, server.SYSTEM_ID, seen)
	})
}

func TestSubmitNamesTheItemInTheJobLogger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &claimingStore{}
		run := claimingRun(t, store, execpool.Config{Name: "test"})
		item := &model.AutomationWorkItem{Id: "item-7", GroupKey: "rule.name:Foo", State: model.AutomationWorkItemApplying}

		ctx, h := capturedLogger()
		ctx = log.NewContext(ctx, log.FromContext(ctx).WithField("automationRunId", "run-1"))

		handle, err := run.Submit(ctx, "Hunter", item, func(ctx context.Context, got *model.AutomationWorkItem) error {
			assert.Same(t, item, got)
			log.FromContext(ctx).Info("probe")

			return nil
		})
		require.NoError(t, err)
		require.NoError(t, run.Await([]*execpool.Handle{handle}))

		fields := lastLoggedFields(h)
		require.NotNil(t, fields)
		assert.Equal(t, "run-1", fields["automationRunId"])
		assert.Equal(t, "item-7", fields["workItemId"])
		assert.Equal(t, "rule.name:Foo", fields["groupKey"])
		assert.Empty(t, store.requeued)
	})
}

func TestAwaitJoinsEveryJobError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &claimingStore{}
		run := claimingRun(t, store, execpool.Config{Name: "test"})

		var handles []*execpool.Handle

		for _, outcome := range []error{nil, errors.New("first"), nil, errors.New("second")} {
			handle, err := run.Submit(context.Background(), "Hunter", &model.AutomationWorkItem{Id: fmt.Sprint(len(handles))},
				func(context.Context, *model.AutomationWorkItem) error { return outcome })
			require.NoError(t, err)

			handles = append(handles, handle)
		}

		err := run.Await(handles)

		require.Error(t, err)
		assert.ErrorContains(t, err, "first")
		assert.ErrorContains(t, err, "second")
		assert.NoError(t, run.Await(nil))
	})
}

func TestAutomationEngineStatus(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedEnabledAutomation(automationTestId, `{}`))

		status := f.ac.getAutomationEngineStatus()
		assert.False(t, status.Running)
		assert.Empty(t, status.ActiveAutomationIds)

		release := make(chan struct{})
		f.kind.executeFunc = func(ctx context.Context, _ *AutomationRun) error {
			<-release

			return nil
		}

		f.startAndWake()

		status = f.ac.getAutomationEngineStatus()
		assert.True(t, status.Running)
		assert.Equal(t, []string{automationTestId}, status.ActiveAutomationIds)
		assert.Zero(t, status.Pool.Running)

		close(release)
		synctest.Wait()

		assert.Empty(t, f.ac.getAutomationEngineStatus().ActiveAutomationIds)
	})
}

func runningItem(id, runId string) *model.AutomationWorkItem {
	return &model.AutomationWorkItem{Id: id, RunId: runId, State: model.AutomationWorkItemRunning, FailedRunIds: []string{"run-0"}}
}

// A running item no job here holds was left by a job that died before its transition. It goes
// back to the queue with the dead run counted against it, so its group is not skipped until a
// restart.
func TestRecoverOrphanedWorkItemsResetsWhatNoJobHolds(t *testing.T) {
	orphan := runningItem("item-orphan", "run-dead")
	pending := &model.AutomationWorkItem{Id: "item-pending", State: model.AutomationWorkItemPending}
	applying := &model.AutomationWorkItem{Id: "item-applying", State: model.AutomationWorkItemApplying}

	store := &claimingStore{items: []*model.AutomationWorkItem{orphan}}
	run := claimingRun(t, store, execpool.Config{Name: "test"})

	recovered := run.recoverOrphanedWorkItems(context.Background(), []*model.AutomationWorkItem{pending, orphan, applying})

	require.Len(t, recovered, 3)
	assert.Same(t, pending, recovered[0])
	assert.Same(t, applying, recovered[2])
	assert.Equal(t, "item-orphan", recovered[1].Id)
	assert.Equal(t, model.AutomationWorkItemPending, recovered[1].State)
	assert.Equal(t, []string{"run-0", "run-dead"}, recovered[1].FailedRunIds)
	assert.Equal(t, []string{"item-orphan: " + ErrAutomationWorkItemInterrupted.Error()}, store.failedRuns)
}

func TestRecoverOrphanedWorkItemsLeavesHeldItemsAlone(t *testing.T) {
	held := runningItem("item-held", "run-1")

	store := &claimingStore{items: []*model.AutomationWorkItem{held}}
	run := claimingRun(t, store, execpool.Config{Name: "test"})

	release := make(chan struct{})
	_, err := run.Pool.Submit(execpool.Job{Key: "Hunter", DedupeKey: held.Id, Run: func(context.Context) error {
		<-release

		return nil
	}})
	require.NoError(t, err)
	defer close(release)

	recovered := run.recoverOrphanedWorkItems(context.Background(), []*model.AutomationWorkItem{held})

	require.Len(t, recovered, 1)
	assert.Same(t, held, recovered[0])
	assert.Empty(t, store.failedRuns)
}

func TestRecoverOrphanedWorkItemsDropsWhatASweepEnded(t *testing.T) {
	store := &claimingStore{}
	run := claimingRun(t, store, execpool.Config{Name: "test"})

	recovered := run.recoverOrphanedWorkItems(context.Background(), []*model.AutomationWorkItem{runningItem("item-gone", "run-dead")})

	assert.Empty(t, recovered)
}

func TestRecoverOrphanedWorkItemsKeepsWhatItCannotReset(t *testing.T) {
	orphan := runningItem("item-orphan", "run-dead")
	store := &claimingStore{items: []*model.AutomationWorkItem{orphan}, failRunErr: errors.New("postgres is down")}
	run := claimingRun(t, store, execpool.Config{Name: "test"})

	recovered := run.recoverOrphanedWorkItems(context.Background(), []*model.AutomationWorkItem{orphan})

	require.Len(t, recovered, 1)
	assert.Same(t, orphan, recovered[0])
	assert.Equal(t, model.AutomationWorkItemRunning, recovered[0].State)
}

// The creator is a record, not the identity a run needs, so an automation without one runs.
func TestTickRunsAnAutomationWithNoCreator(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		stored := storedEnabledAutomation(automationTestId, `{}`)
		stored.UserId = ""

		f := newEngineFixture(t, stored)

		f.startAndWake()

		opens, _, _ := f.snapshot()
		assert.Equal(t, 1, opens)
	})
}

func TestTickListsTheBuiltinAndRunsItOnceEnabled(t *testing.T) {
	licenseOAI(t)

	t.Run("never saved: live but never due", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newEngineFixture(t)
			seedBuiltinAutomation(f.ac)

			f.startAndWake()

			sweeps := f.sweepsSeen()
			require.Len(t, sweeps, 1)
			assert.Equal(t, []string{BuiltinAlertTriageAutomationId}, sweeps[0])

			opens, _, _ := f.snapshot()
			assert.Zero(t, opens)
		})
	})

	t.Run("stored enabled copy: runs", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newEngineFixture(t, storedEnabledAutomation(BuiltinAlertTriageAutomationId, `{}`))
			seedBuiltinAutomation(f.ac)

			f.startAndWake()

			opens, _, _ := f.snapshot()
			assert.Equal(t, 1, opens)
		})
	})
}

// waitForStop is a kind that holds its run until it is cancelled.
func waitForStop(ctx context.Context, _ *AutomationRun) error {
	<-ctx.Done()

	return context.Cause(ctx)
}

// Run now ignores whether the automation is enabled or due, and leaves a disabled one disabled.
func TestRunNowStartsAnAutomationWhetherOrNotItIsEnabled(t *testing.T) {
	licenseOAI(t)

	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				automation := storedAutomationWithParams(automationTestId, `{}`)
				automation.Enabled = enabled
				f := newEngineFixture(t, automation)

				f.ac.startAutomationScheduler()
				synctest.Wait()

				reply := f.runNow(automationTestId, "user-1")
				synctest.Wait()

				require.NoError(t, reply.err)
				assert.Equal(t, "run-1", reply.run.Id)
				assert.Equal(t, []string{automationTestId + ":user-1"}, f.openedSeen())

				_, ticks, closes := f.snapshot()
				assert.Zero(t, ticks, "a Run now doesn't run a tick")
				require.Len(t, closes, 1)
				assert.Equal(t, string(model.AutomationRunSucceeded), closes[0].state)

				assert.Equal(t, enabled, writtenAutomations(t, f.cfg.settings[0])[0].Enabled)
			})
		})
	}
}

func TestRunNowRefusals(t *testing.T) {
	licenseOAI(t)

	unknownKind := storedAutomationWithParams(automationTestId, `{}`)
	unknownKind.AutomationKind = "no_such_kind"

	cases := []struct {
		name   string
		stored *model.Automation
		// The store is scripted by setup alone, on a fixture that only answers ticks.
		bare bool
		// The open finds an in-flight row nothing owns, which is failed as abandoned.
		abandoned bool
		setup     func(t *testing.T, f *engineFixture)
		id        string
		wantErr   error
		wantText  string
	}{
		{name: "a run is registered", wantErr: database.ErrAutomationRunInFlight,
			setup: func(t *testing.T, f *engineFixture) {
				t.Cleanup(f.ac.registerAutomationRun(automationTestId, "run-0", func(error) {}))
			}},
		{name: "a row still in flight after the one nothing owns is closed", bare: true, abandoned: true, wantErr: database.ErrAutomationRunInFlight},
		{name: "the automation doesn't exist", id: otherAutomationTestId, wantErr: ErrAutomationNotFound},
		{name: "its kind doesn't resolve", stored: unknownKind, wantErr: ErrAutomationKindNotFound},
		{name: "its agent doesn't resolve", wantErr: ErrAutomationAgentUnavailable,
			setup: func(t *testing.T, f *engineFixture) {
				f.ac.agents[automationTestAgent] = model.Agent{Name: automationTestAgent}
			}},
		{name: "the open fails", bare: true, wantText: "connection reset",
			setup: func(t *testing.T, f *engineFixture) {
				mRow := &mockdb.MockRow{}
				mRow.On("Scan", runRowScanArgs...).Return(errors.New("connection reset"))
				f.mDB.On("QueryRow", mock.Anything, sqlLike("INSERT INTO automation_runs"), mock.Anything, mock.Anything).Return(mRow)
			}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stored := cmp.Or(tc.stored, storedAutomationWithParams(automationTestId, `{}`))

				var f *engineFixture
				if tc.bare {
					f = newBareEngineFixture(t, stored)
					f.scriptTicks()
				} else {
					f = newEngineFixture(t, stored)
				}

				var failed *atomic.Int32
				if tc.abandoned {
					f.scriptOpenRunInFlight()
					failed = f.scriptCloseAbandonedRun(1)
				}
				if tc.setup != nil {
					tc.setup(t, f)
				}
				f.ac.startAutomationScheduler()

				reply := f.runNow(cmp.Or(tc.id, automationTestId), "user-1")

				switch {
				case tc.wantText != "":
					assert.EqualError(t, reply.err, tc.wantText)
				case tc.wantErr == ErrAutomationAgentUnavailable:
					// Bare, so the response body matches its i18n key.
					assert.Equal(t, tc.wantErr, reply.err)
				default:
					assert.ErrorIs(t, reply.err, tc.wantErr)
				}
				assert.Nil(t, reply.run)
				assert.Empty(t, f.openedSeen())
				if failed != nil {
					assert.EqualValues(t, 1, failed.Load())
				}
			})
		})
	}
}

// An unlicensed worker, or one shutting down, answers a request without opening anything.
func TestRunNowServedWithoutOpening(t *testing.T) {
	stopped, cancel := context.WithCancelCause(context.Background())
	cancel(ErrAutomationSchedulerStopped)

	cases := []struct {
		name    string
		ctx     context.Context
		wantErr error
	}{
		{name: "the worker is shutting down", ctx: stopped, wantErr: ErrAutomationSchedulerUnavailable},
		{name: "no license", ctx: context.Background(), wantErr: ErrAutomationUnlicensed},
	}

	licensing.Shutdown()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newEngineFixture(t, storedAutomationWithParams(automationTestId, `{}`))

			req := &automationRunNowRequest{automationId: automationTestId, startedBy: "user-1", reply: make(chan automationRunNowReply, 1)}
			f.ac.serveAutomationRunNow(&automationScheduler{ctx: tc.ctx}, req)

			reply := <-req.reply
			assert.ErrorIs(t, reply.err, tc.wantErr)
			assert.Nil(t, reply.run)
			assert.Empty(t, f.openedSeen())

			_, ticks, _ := f.snapshot()
			assert.Zero(t, ticks)
		})
	}
}

// The worker reads the automation under configWriteMu, so a save that lands first is what runs.
// Not in a synctest bubble: a goroutine blocked on a mutex never counts as durably blocked.
func TestRunNowUsesTheDefinitionStoredWhenItOpens(t *testing.T) {
	licenseOAI(t)

	f := newEngineFixture(t, storedAutomationWithParams(automationTestId, `{"limit":10}`))

	params := make(chan string, 1)
	f.kind.executeFunc = func(_ context.Context, run *AutomationRun) error {
		params <- string(run.Task.Params)

		return nil
	}

	f.ac.startAutomationScheduler()

	f.ac.configWriteMu.Lock()
	replies := make(chan automationRunNowReply, 1)
	go func() { replies <- f.runNow(automationTestId, "user-1") }()

	// Long enough for the worker to take the request and wait on the lock.
	time.Sleep(50 * time.Millisecond)

	f.cfg.replace(automationsSetting(t, storedAutomationWithParams(automationTestId, `{"limit":25}`)))
	f.ac.configWriteMu.Unlock()

	require.NoError(t, (<-replies).err)
	assert.Equal(t, `{"limit":25}`, <-params)
}

func TestRunNowRunIsLeftOpenAtShutdown(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedAutomationWithParams(automationTestId, `{}`))
		f.kind.executeFunc = waitForStop

		f.ac.startAutomationScheduler()
		require.NoError(t, f.runNow(automationTestId, "user-1").err)
		synctest.Wait()

		f.ac.stopAutomationScheduler(context.Background())
		synctest.Wait()

		_, _, closes := f.snapshot()
		assert.Empty(t, closes)
	})
}

// A caller that stops waiting still gets the run it asked for, and its start is logged.
func TestRunNowLogsTheStartWithoutTheCaller(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t, storedAutomationWithParams(automationTestId, `{}`))
		f.kind.executeFunc = waitForStop
		ctx, h := capturedLogger()
		f.ac.srv.Context = ctx

		f.ac.startAutomationScheduler()
		synctest.Wait()

		f.ac.automationWorkerMu.Lock()
		s := f.ac.automationScheduler
		f.ac.automationWorkerMu.Unlock()

		// Nobody reads the reply; its buffer keeps the worker from blocking.
		s.runNow <- &automationRunNowRequest{automationId: automationTestId, startedBy: "user-1", reply: make(chan automationRunNowReply, 1)}
		synctest.Wait()

		assert.True(t, f.ac.isAutomationRunning(automationTestId))

		var started log.Fields
		for _, entry := range h.Entries {
			if entry.Message == "automation run started manually" {
				started = entry.Fields
			}
		}
		require.NotNil(t, started)
		assert.Equal(t, automationTestId, started["automationId"])
		assert.Equal(t, "run-1", started["automationRunId"])
		assert.Equal(t, "user-1", started["automationStartedBy"])
	})
}

// Run now opens only the automation it names; another one that is due waits for the next tick.
func TestRunNowLeavesOtherDueAutomationsToTheTick(t *testing.T) {
	licenseOAI(t)

	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t,
			storedEnabledAutomation(automationTestId, `{}`),
			storedEnabledAutomation(otherAutomationTestId, `{}`))

		f.ac.startAutomationScheduler()
		require.NoError(t, f.runNow(automationTestId, "user-1").err)
		synctest.Wait()

		assert.Equal(t, []string{automationTestId + ":user-1"}, f.openedSeen())

		f.ac.wakeAutomationScheduler()
		synctest.Wait()

		assert.Contains(t, f.openedSeen(), otherAutomationTestId+":")
	})
}

// A Run now run of automationTestId is stopped by user-2 at some point in its life; act stops it,
// releasing a held run where the case needs it to finish only after other events.
func TestStoppingARunningRun(t *testing.T) {
	licenseOAI(t)

	stop := func(f *engineFixture) string {
		return f.ac.stopRegisteredAutomationRun(context.Background(), automationTestId, "run-1", "user-2")
	}

	cases := []struct {
		name string
		// The stopped close's answer; without it the store sees no stopped close at all.
		scriptClose bool
		requeued    int
		closeErr    error
		// The run ignores its cancel until released, instead of ending as soon as it is cancelled.
		hold bool
		act  func(t *testing.T, f *engineFixture, release func())
		// The engine writes a stopped close, leaving the stopper to the mark.
		wantStoppedClose bool
		// The run closes failed with this cause instead.
		wantFailed error
		check      func(t *testing.T, f *engineFixture, h *memory.Handler)
	}{
		{name: "closes as stopped", scriptClose: true, requeued: 2, wantStoppedClose: true,
			act: func(t *testing.T, f *engineFixture, _ func()) {
				assert.Equal(t, "run-1", stop(f))
				synctest.Wait()
			},
			check: func(t *testing.T, f *engineFixture, h *memory.Handler) {
				assert.False(t, f.ac.isAutomationRunning(automationTestId))

				last := h.Entries[len(h.Entries)-1]
				assert.Equal(t, "automation run stopped", last.Message)
				assert.Equal(t, 2, last.Fields["requeuedWorkItems"])
				assert.Equal(t, "run-1", last.Fields["automationRunId"])
			}},
		// A close that doesn't land leaves the row open and charges nothing; a second Stop or the
		// next due run closes it.
		{name: "a close that fails stays open", scriptClose: true, closeErr: errors.New("postgres is down"), wantStoppedClose: true,
			act: func(t *testing.T, f *engineFixture, _ func()) {
				stop(f)
				synctest.Wait()
			},
			check: func(t *testing.T, f *engineFixture, h *memory.Handler) {
				last := h.Entries[len(h.Entries)-1]
				assert.Equal(t, log.ErrorLevel, last.Level)
				assert.Equal(t, "run-1", last.Fields["automationRunId"])
				assert.Equal(t, automationTestId, last.Fields["automationId"])
			}},
		// The first cause set wins: a Stop before a shutdown still closes the run as stopped.
		{name: "stopped, then shut down", scriptClose: true, hold: true, wantStoppedClose: true,
			act: func(t *testing.T, f *engineFixture, release func()) {
				stop(f)
				go f.ac.stopAutomationScheduler(context.Background())
				synctest.Wait()
				release()
				synctest.Wait()
			}},
		// The Stop marks the row, but the params cause wins and the run fails; that close clears the mark.
		{name: "a stop after a params change", hold: true, wantFailed: ErrAutomationParamsChanged,
			act: func(t *testing.T, f *engineFixture, release func()) {
				f.ac.interruptAutomationRun(automationTestId)
				stop(f)
				release()
				synctest.Wait()
			}},
		// The Stop marks the row but writes no close; reconcile closes it as stopped from the mark at
		// the next start.
		{name: "a stop after a shutdown began", hold: true,
			act: func(t *testing.T, f *engineFixture, release func()) {
				go f.ac.stopAutomationScheduler(context.Background())
				synctest.Wait()
				stop(f)
				release()
				synctest.Wait()
			}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newEngineFixture(t, storedAutomationWithParams(automationTestId, `{}`))
				f.scriptMarkStopping()
				if tc.scriptClose {
					f.scriptCloseStoppedRun(tc.requeued, tc.closeErr)
				}

				released := make(chan struct{})
				f.kind.executeFunc = waitForStop
				if tc.hold {
					f.kind.executeFunc = func(ctx context.Context, _ *AutomationRun) error {
						<-ctx.Done()
						<-released

						return nil
					}
				}

				ctx, h := capturedLogger()
				f.ac.srv.Context = ctx

				f.ac.startAutomationScheduler()
				require.NoError(t, f.runNow(automationTestId, "user-1").err)
				synctest.Wait()

				tc.act(t, f, func() { close(released) })

				marks, stopped := f.stopsSeen()
				assert.Equal(t, []string{"user-2"}, marks)
				if tc.wantStoppedClose {
					assert.Equal(t, []string{"run-1:" + automationTestId + ":"}, stopped)
				} else {
					assert.Empty(t, stopped)
				}

				_, _, closes := f.snapshot()
				if tc.wantFailed != nil {
					require.Len(t, closes, 1)
					assert.Equal(t, string(model.AutomationRunFailed), closes[0].state)
					assert.Equal(t, tc.wantFailed.Error(), closes[0].cause)
				} else {
					assert.Empty(t, closes, "a stopped run never closes as failed")
				}

				if tc.check != nil {
					tc.check(t, f, h)
				}
			})
		})
	}
}
