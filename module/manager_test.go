// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package module

import (
	"sync"
	"testing"

	"github.com/apex/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMeetsPrerequisites(tester *testing.T) {
	mgr := NewModuleManager()
	mcm := make(ModuleConfigMap)

	prereqs := make([]string, 0)
	prereqs = append(prereqs, "foo")
	prereqs = append(prereqs, "bar")

	actual := mgr.meetsPrerequisites(prereqs, mcm)
	assert.False(tester, actual)

	mcm["foo"] = make(ModuleConfig)
	actual = mgr.meetsPrerequisites(prereqs, mcm)
	assert.False(tester, actual)

	mcm["bar"] = make(ModuleConfig)
	actual = mgr.meetsPrerequisites(prereqs, mcm)
	assert.True(tester, actual)
}

func TestInitModulesSkipsRetiredModule(tester *testing.T) {
	mgr := NewModuleManager()
	mcm := ModuleConfigMap{"influxdb": make(ModuleConfig)}

	initialized, err := mgr.initModules(map[string]Module{}, mcm, false)
	assert.NoError(tester, err)
	assert.Empty(tester, initialized)
}

func TestInitModulesUnknownModule(tester *testing.T) {
	mgr := NewModuleManager()
	mcm := ModuleConfigMap{"bogus": make(ModuleConfig)}

	initialized, err := mgr.initModules(map[string]Module{}, mcm, false)
	assert.EqualError(tester, err, "Module does not exist: bogus")
	assert.Empty(tester, initialized)
}

// recordingModule is a test double that records how often each lifecycle
// method was called so tests can assert a retired module is skipped instead
// of initialized. Lifecycle methods run on the manager's own goroutines, so
// the counters are guarded like a real module guards its state.
type recordingModule struct {
	mu         sync.Mutex
	initCalls  int
	startCalls int
	initErr    error
	prereqs    []string
	running    bool
}

func (m *recordingModule) PrerequisiteModules() []string { return m.prereqs }

func (m *recordingModule) Init(config ModuleConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.initCalls++
	return m.initErr
}

func (m *recordingModule) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.startCalls++
	m.running = true
	return nil
}

func (m *recordingModule) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.running = false
	return nil
}

func (m *recordingModule) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

func (m *recordingModule) counts() (int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.initCalls, m.startCalls
}

// logCapturer collects entries passed to the apex default logger so tests
// can assert warning text and fields without scraping output.
type logCapturer struct {
	entries []*log.Entry
}

func (c *logCapturer) HandleLog(e *log.Entry) error {
	c.entries = append(c.entries, e)
	return nil
}

// captureLogs redirects the default logger for the duration of fn and
// returns everything it logged.
func captureLogs(fn func()) []*log.Entry {
	capturer := &logCapturer{}
	if logger, ok := log.Log.(*log.Logger); ok {
		origHandler, origLevel := logger.Handler, logger.Level
		logger.Handler, logger.Level = capturer, log.DebugLevel
		defer func() { logger.Handler, logger.Level = origHandler, origLevel }()
	}
	fn()
	return capturer.entries
}

// A retired module listed alongside a valid module must not abort the launch:
// the valid module still initializes and starts.
func TestLaunchModulesRetiredModuleAlongsideValidModule(tester *testing.T) {
	mgr := NewModuleManager()
	valid := &recordingModule{}
	retired := &recordingModule{}
	available := map[string]Module{"valid": valid, "influxdb": retired}
	mcm := ModuleConfigMap{
		"influxdb": make(ModuleConfig),
		"valid":    make(ModuleConfig),
	}

	err := mgr.LaunchModules(available, mcm, false)
	assert.NoError(tester, err)

	mgr.TerminateModules()

	validInit, validStart := valid.counts()
	assert.Equal(tester, 1, validInit)
	assert.Equal(tester, 1, validStart)
	retiredInit, retiredStart := retired.counts()
	assert.Equal(tester, 0, retiredInit)
	assert.Equal(tester, 0, retiredStart)
}

// A retired name that also exists in the available module map is still
// skipped; its Init must not run.
func TestInitModulesRetiredModuleInAvailableIsSkipped(tester *testing.T) {
	mgr := NewModuleManager()
	retired := &recordingModule{}
	available := map[string]Module{"influxdb": retired}
	mcm := ModuleConfigMap{"influxdb": make(ModuleConfig)}

	initialized, err := mgr.initModules(available, mcm, false)
	assert.NoError(tester, err)
	assert.Empty(tester, initialized)
	retiredInit, _ := retired.counts()
	assert.Equal(tester, 0, retiredInit)
}

// Skipping the retired module must leave a Warn with the specific field name
// so admins can find and remove the stale configuration entry.
func TestInitModulesRetiredModuleLogsWarning(tester *testing.T) {
	mgr := NewModuleManager()
	mcm := ModuleConfigMap{"influxdb": make(ModuleConfig)}

	var err error
	entries := captureLogs(func() {
		_, err = mgr.initModules(map[string]Module{}, mcm, false)
	})
	require.NoError(tester, err)

	var warning *log.Entry
	for _, entry := range entries {
		if entry.Message == "Skipping retired module; remove it from the SOC configuration" {
			warning = entry
			break
		}
	}
	require.NotNil(tester, warning, "expected a warning naming the retired module")
	assert.Equal(tester, log.WarnLevel, warning.Level)
	assert.Equal(tester, "influxdb", warning.Fields.Get("retiredModule"))

	// The skip must not also be reported as a missing-module error.
	for _, entry := range entries {
		assert.NotEqual(tester, "Module does not exist", entry.Message)
	}
}

// An unknown name that is not retired must still fail the launch.
func TestInitModulesUnknownModuleAlongsideRetiredModule(tester *testing.T) {
	mgr := NewModuleManager()
	mcm := ModuleConfigMap{
		"influxdb": make(ModuleConfig),
		"bogus":    make(ModuleConfig),
	}

	_, err := mgr.initModules(map[string]Module{}, mcm, false)
	assert.ErrorContains(tester, err, "Module does not exist: bogus")
}
