// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package postgresmetrics

import (
	"context"
	"embed"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/apex/log"
	"github.com/security-onion-solutions/securityonion-soc/db"
	"github.com/security-onion-solutions/securityonion-soc/licensing"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/server/modules/postgresmetrics/database"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type MockRow struct {
	values []interface{}
	err    error
}

func (m *MockRow) Scan(dest ...interface{}) error {
	if m.err != nil {
		return m.err
	}
	if len(dest) != len(m.values) {
		return errors.New("mismatch scan count")
	}
	for i, val := range m.values {
		switch d := dest[i].(type) {
		case *string:
			*d = val.(string)
		case *int:
			*d = val.(int)
		case *float64:
			*d = val.(float64)
		case *bool:
			*d = val.(bool)
		case *time.Time:
			*d = val.(time.Time)
		default:
			return errors.New("unsupported scan destination type")
		}
	}
	return nil
}

type MockRows struct {
	rows  [][]interface{}
	index int
	err   error
}

func (m *MockRows) Close()     {}
func (m *MockRows) Err() error { return m.err }
func (m *MockRows) Next() bool {
	m.index++
	return m.index <= len(m.rows)
}
func (m *MockRows) Scan(dest ...interface{}) error {
	row := m.rows[m.index-1]
	if len(dest) != len(row) {
		return errors.New("mismatch scan count")
	}
	for i, val := range row {
		switch d := dest[i].(type) {
		case *string:
			*d = val.(string)
		case *int:
			*d = val.(int)
		case *float64:
			*d = val.(float64)
		case *bool:
			*d = val.(bool)
		case *time.Time:
			*d = val.(time.Time)
		default:
			return errors.New("unsupported scan destination type")
		}
	}
	return nil
}

type MockDB struct {
	QueryFunc    func(sql string, args ...interface{}) (db.Rows, error)
	QueryRowFunc func(sql string, args ...interface{}) db.Row
}

func (m *MockDB) Exec(ctx context.Context, sql string, args ...any) error { return nil }
func (m *MockDB) QueryRow(ctx context.Context, sql string, args ...any) db.Row {
	if m.QueryRowFunc != nil {
		return m.QueryRowFunc(sql, args...)
	}
	if contains(sql, "to_regclass") {
		return &MockRow{values: []interface{}{true}}
	}
	return &MockRow{}
}
func (m *MockDB) Query(ctx context.Context, sql string, args ...any) (db.Rows, error) {
	if m.QueryFunc != nil {
		return m.QueryFunc(sql, args...)
	}
	return &MockRows{}, nil
}
func (m *MockDB) Begin(ctx context.Context) (db.Tx, error)                      { return nil, nil }
func (m *MockDB) Migrate(ctx context.Context, fs embed.FS, module string) error { return nil }
func (m *MockDB) Close()                                                        {}

func TestPostgresMetrics_Init(t *testing.T) {
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	pm := NewPostgresMetrics(srv)
	pm.Init(10000, 600)
	assert.Equal(t, 10000, pm.cacheExpirationMs)
	assert.Equal(t, 600, pm.maxMetricAgeSeconds)
}

func TestPostgresMetrics_GetTimeSeriesMetrics(t *testing.T) {
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	mockDb := &MockDB{
		QueryFunc: func(sql string, args ...interface{}) (db.Rows, error) {
			now := time.Now()
			return &MockRows{
				rows: [][]interface{}{
					{now, 25.5},
				},
			}, nil
		},
	}
	srv.DB = mockDb
	pm := NewPostgresMetrics(srv)
	pm.Init(10000, 600)

	ctx := context.Background()
	startTime := time.Now().Add(-1 * time.Hour)
	endTime := time.Now()

	res, err := pm.GetTimeSeriesMetrics(ctx, "host1", "", "cpu", startTime, endTime)
	assert.NoError(t, err)
	assert.Contains(t, res, "cpu_used")
	assert.Len(t, res["cpu_used"], 1)
	assert.Equal(t, 25.5, res["cpu_used"][0].Value)

	res, err = pm.GetTimeSeriesMetrics(ctx, "host1", "", "memory", startTime, endTime)
	assert.NoError(t, err)
	assert.Contains(t, res, "memory_used")

	res, err = pm.GetTimeSeriesMetrics(ctx, "host1", "", "load", startTime, endTime)
	assert.NoError(t, err)
	assert.Contains(t, res, "load1")

	res, err = pm.GetTimeSeriesMetrics(ctx, "host1", "", "disk", startTime, endTime)
	assert.NoError(t, err)
	assert.Contains(t, res, "disk_used_root")
}

func TestPostgresMetricsModule_PrerequisiteModules(t *testing.T) {
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	mod := NewPostgresMetricsModule(srv)
	assert.Equal(t, []string{"postgres"}, mod.PrerequisiteModules())
}

func contains(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	if len(s) < len(substr) {
		return false
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestPostgresMetrics_UpdateNodeMetrics_And_GetGridEps(t *testing.T) {
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))

	// Set up our mock DB with query dispatching
	mockDb := &MockDB{
		QueryFunc: func(sql string, args ...interface{}) (db.Rows, error) {
			if contains(sql, "telegraf.cpu") {
				return &MockRows{rows: [][]interface{}{{"host1", 95.0}}}, nil
			}
			if contains(sql, "telegraf.mem") {
				if contains(sql, "total") {
					return &MockRows{rows: [][]interface{}{{"host1", 16000000000.0}}}, nil // 16GB total in bytes
				}
				return &MockRows{rows: [][]interface{}{{"host1", 50.0}}}, nil // 50% used
			}
			if contains(sql, "telegraf.swap") {
				if contains(sql, "total") {
					return &MockRows{rows: [][]interface{}{{"host1", 4000000000.0}}}, nil // 4GB in bytes
				}
				return &MockRows{rows: [][]interface{}{{"host1", 10.0}}}, nil // 10% used
			}
			if contains(sql, "telegraf.system") {
				if contains(sql, "load1") || contains(sql, "load5") || contains(sql, "load15") {
					return &MockRows{rows: [][]interface{}{{"host1", 1.0}}}, nil
				}
				if contains(sql, "uptime") {
					return &MockRows{rows: [][]interface{}{{"host1", 3600}}}, nil
				}
			}
			if contains(sql, "telegraf.disk") {
				if contains(sql, "total") {
					return &MockRows{rows: [][]interface{}{{"host1", 100000000000.0}}}, nil // 100GB in bytes
				}
				return &MockRows{rows: [][]interface{}{{"host1", 45.0}}}, nil // 45% used
			}
			if contains(sql, "telegraf.raid") {
				return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
			}
			if contains(sql, "telegraf.sostatus") {
				if contains(sql, "fields->>'status'") {
					return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
				}
				return &MockRows{rows: [][]interface{}{{"host1", `{"foo":"bar"}`}}}, nil
			}
			if contains(sql, "telegraf.consumptioneps") {
				return &MockRows{rows: [][]interface{}{{"host1", 150}}}, nil
			}
			if contains(sql, "telegraf.elasticsearch_cluster_health") {
				return &MockRows{rows: [][]interface{}{{"host1", "green"}}}, nil
			}
			if contains(sql, "telegraf.node_config") {
				return &MockRows{rows: [][]interface{}{{"host1", "eth0", "eth1"}}}, nil
			}
			if contains(sql, "telegraf.net") {
				return &MockRows{rows: [][]interface{}{
					{"host1", "eth0", 1000000.0, 500000.0, 0.0},
					{"host1", "eth1", 2000000.0, 0.0, 5.0},
				}}, nil
			}
			if contains(sql, "telegraf.pcapage") || contains(sql, "telegraf.suridrop") || contains(sql, "telegraf.zeekdrop") || contains(sql, "telegraf.zeekcaptureloss") || contains(sql, "telegraf.elasticsearch_indices") {
				return &MockRows{rows: [][]interface{}{{"host1", 1.0}}}, nil
			}
			if contains(sql, "telegraf.surirules") {
				if contains(sql, "loaded") || contains(sql, "failed") {
					return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
				}
				return &MockRows{rows: [][]interface{}{{"host1", "loaded"}}}, nil
			}
			if contains(sql, "telegraf.redisqueue") || contains(sql, "telegraf.salt") || contains(sql, "telegraf.os") || contains(sql, "telegraf.features") {
				return &MockRows{rows: [][]interface{}{{"host1", 1}}}, nil
			}
			if contains(sql, "::bigint") || contains(sql, "::int") {
				return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
			}
			return &MockRows{rows: [][]interface{}{{"host1", 0.0}}}, nil
		},
	}
	srv.DB = mockDb

	pm := NewPostgresMetrics(srv)
	pm.Init(10000, 600)

	ctx := context.Background()

	// Test GetGridEps
	eps := pm.GetGridEps(ctx)
	assert.Equal(t, 150, eps)

	// Test UpdateNodeMetrics
	node := &model.Node{
		Id:               "host1",
		ConnectionStatus: model.NodeStatusOk,
	}
	status := pm.UpdateNodeMetrics(ctx, node)
	assert.True(t, status) // Node status should change to OK/true

	// Verify the updated node attributes
	assert.Equal(t, 5.0, node.CpuUsedPct) // 100 - 95.0
	assert.Equal(t, 50.0, node.MemoryUsedPct)
	assert.Equal(t, 16.0, node.MemoryTotalGB)
	assert.Equal(t, 1.0, node.Load1m)
	assert.Equal(t, 1.0, node.Load5m)
	assert.Equal(t, 1.0, node.Load15m)
	assert.Equal(t, 100.0, node.DiskTotalRootGB)
	assert.Equal(t, 45.0, node.DiskUsedRootPct)
	assert.Equal(t, 3600, node.OsUptimeSeconds)
	assert.Equal(t, model.NodeStatusOk, node.RaidStatus)
	assert.Equal(t, model.NodeStatusOk, node.ProcessStatus)
	assert.Equal(t, `{"foo":"bar"}`, node.ProcessJson)
	assert.Equal(t, model.NodeStatusOk, node.EventstoreStatus)
}

func TestPostgresMetrics_GetGridEps_SearchStageOnly(t *testing.T) {
	isSearchStageQuery := func(sql string, args []interface{}) bool {
		if !contains(sql, "tag.tags->>'stage'") {
			return false
		}
		for _, arg := range args {
			if arg == "search" {
				return true
			}
		}
		return false
	}

	for _, searchRows := range [][][]interface{}{
		{{"search-host", 100}},
		{},
	} {
		filteredQueries := 0
		unfilteredQueries := 0
		srv := server.NewFakeAuthorizedServer(make(map[string][]string))
		srv.DB = &MockDB{
			QueryFunc: func(sql string, args ...interface{}) (db.Rows, error) {
				if contains(sql, "telegraf.consumptioneps") {
					if isSearchStageQuery(sql, args) {
						filteredQueries++
						return &MockRows{rows: searchRows}, nil
					}
					unfilteredQueries++
					return &MockRows{rows: [][]interface{}{{"search-host", 100}, {"receiver", 100}}}, nil
				}
				return &MockRows{}, nil
			},
		}

		pm := NewPostgresMetrics(srv)
		pm.Init(10000, 600)

		eps := pm.GetGridEps(context.Background())
		assert.Equal(t, 1, filteredQueries)
		assert.Equal(t, 1, unfilteredQueries)
		assert.Equal(t, 100*len(searchRows), eps)
		assert.Equal(t, 100, pm.consumptionEps["receiver"])
	}
}

func TestPostgresMetrics_UpdateNodeMetrics_LicenseFeatures(t *testing.T) {
	defer licensing.Shutdown()

	tests := []struct {
		name            string
		fps             bool
		lks             bool
		kafka           bool
		licensedFeature string
		expectedStatus  string
	}{
		{name: "fips unlicensed", fps: true, licensedFeature: licensing.FEAT_STG, expectedStatus: licensing.LICENSE_STATUS_EXCEEDED},
		{name: "luks unlicensed", lks: true, licensedFeature: licensing.FEAT_STG, expectedStatus: licensing.LICENSE_STATUS_EXCEEDED},
		{name: "kafka unlicensed", kafka: true, licensedFeature: licensing.FEAT_STG, expectedStatus: licensing.LICENSE_STATUS_EXCEEDED},
		{name: "fips licensed", fps: true, licensedFeature: licensing.FEAT_FPS, expectedStatus: licensing.LICENSE_STATUS_ACTIVE},
		{name: "luks licensed", lks: true, licensedFeature: licensing.FEAT_LKS, expectedStatus: licensing.LICENSE_STATUS_ACTIVE},
		{name: "kafka licensed", kafka: true, licensedFeature: licensing.FEAT_GMD, expectedStatus: licensing.LICENSE_STATUS_ACTIVE},
		{name: "nothing detected", licensedFeature: licensing.FEAT_STG, expectedStatus: licensing.LICENSE_STATUS_ACTIVE},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			licensing.Test(tt.licensedFeature, 0, 0, "", "")

			srv := server.NewFakeAuthorizedServer(make(map[string][]string))
			srv.DB = &MockDB{
				QueryFunc: func(sql string, args ...interface{}) (db.Rows, error) {
					if contains(sql, "telegraf.features") {
						if (contains(sql, "fields->>'fps'") && tt.fps) || (contains(sql, "fields->>'lks'") && tt.lks) {
							return &MockRows{rows: [][]interface{}{{"host1", 1}}}, nil
						}
						return &MockRows{rows: [][]interface{}{}}, nil
					}
					if contains(sql, "telegraf.sostatus") {
						if contains(sql, "fields->>'status'") {
							return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
						}
						if tt.kafka {
							return &MockRows{rows: [][]interface{}{{"host1", `{"status_code":0,"containers":[{"Name":"so-kafka","Status":"running","Details":""}]}`}}}, nil
						}
						return &MockRows{rows: [][]interface{}{{"host1", `{"status_code":0,"containers":[{"Name":"so-nginx","Status":"running","Details":""}]}`}}}, nil
					}
					if contains(sql, "telegraf.elasticsearch_cluster_health") {
						return &MockRows{rows: [][]interface{}{{"host1", "green"}}}, nil
					}
					if contains(sql, "telegraf.node_config") {
						return &MockRows{rows: [][]interface{}{{"host1", "eth0", "eth1"}}}, nil
					}
					if contains(sql, "telegraf.net") {
						return &MockRows{rows: [][]interface{}{
							{"host1", "eth0", 1000000.0, 500000.0, 0.0},
							{"host1", "eth1", 2000000.0, 0.0, 5.0},
						}}, nil
					}
					if contains(sql, "telegraf.surirules") {
						if contains(sql, "loaded") || contains(sql, "failed") {
							return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
						}
						return &MockRows{rows: [][]interface{}{{"host1", "loaded"}}}, nil
					}
					if contains(sql, "::bigint") || contains(sql, "::int") {
						return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
					}
					return &MockRows{rows: [][]interface{}{{"host1", 0.0}}}, nil
				},
			}

			pm := NewPostgresMetrics(srv)
			pm.Init(10000, 600)

			node := &model.Node{
				Id:               "host1",
				ConnectionStatus: model.NodeStatusOk,
			}
			pm.UpdateNodeMetrics(context.Background(), node)

			assert.Equal(t, tt.expectedStatus, licensing.GetStatus())
		})
	}
}

func TestPostgresMetrics_UpdateNodeMetrics_MissingRaidTable(t *testing.T) {
	raidQueried := false
	mockDb := &MockDB{
		QueryRowFunc: func(sql string, args ...interface{}) db.Row {
			if contains(sql, "to_regclass") {
				return &MockRow{values: []interface{}{false}}
			}
			return &MockRow{}
		},
		QueryFunc: func(sql string, args ...interface{}) (db.Rows, error) {
			if contains(sql, "telegraf.raid") {
				raidQueried = true
				return nil, errors.New("should not be called when table does not exist")
			}
			if contains(sql, "telegraf.cpu") {
				return &MockRows{rows: [][]interface{}{{"host1", 95.0}}}, nil
			}
			if contains(sql, "telegraf.mem") || contains(sql, "telegraf.swap") {
				return &MockRows{rows: [][]interface{}{{"host1", 50.0}}}, nil
			}
			if contains(sql, "telegraf.system") {
				if contains(sql, "load1") || contains(sql, "load5") || contains(sql, "load15") {
					return &MockRows{rows: [][]interface{}{{"host1", 1.0}}}, nil
				}
				if contains(sql, "uptime") {
					return &MockRows{rows: [][]interface{}{{"host1", 3600}}}, nil
				}
			}
			if contains(sql, "telegraf.disk") {
				if contains(sql, "total") {
					return &MockRows{rows: [][]interface{}{{"host1", 100000000000.0}}}, nil // 100GB in bytes
				}
				return &MockRows{rows: [][]interface{}{{"host1", 45.0}}}, nil // 45% used
			}
			if contains(sql, "telegraf.sostatus") {
				if contains(sql, "fields->>'status'") {
					return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
				}
				return &MockRows{rows: [][]interface{}{{"host1", `{"foo":"bar"}`}}}, nil
			}
			if contains(sql, "telegraf.consumptioneps") {
				return &MockRows{rows: [][]interface{}{{"host1", 150}}}, nil
			}
			if contains(sql, "telegraf.elasticsearch_cluster_health") {
				return &MockRows{rows: [][]interface{}{{"host1", "green"}}}, nil
			}
			if contains(sql, "telegraf.node_config") {
				return &MockRows{rows: [][]interface{}{{"host1", "eth0", "eth1"}}}, nil
			}
			if contains(sql, "telegraf.net") {
				return &MockRows{rows: [][]interface{}{
					{"host1", "eth0", 1000000.0, 500000.0, 0.0},
					{"host1", "eth1", 2000000.0, 0.0, 5.0},
				}}, nil
			}
			if contains(sql, "telegraf.pcapage") || contains(sql, "telegraf.suridrop") || contains(sql, "telegraf.zeekdrop") || contains(sql, "telegraf.zeekcaptureloss") || contains(sql, "telegraf.elasticsearch_indices") {
				return &MockRows{rows: [][]interface{}{{"host1", 1.0}}}, nil
			}
			if contains(sql, "telegraf.surirules") {
				if contains(sql, "loaded") || contains(sql, "failed") {
					return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
				}
				return &MockRows{rows: [][]interface{}{{"host1", "loaded"}}}, nil
			}
			if contains(sql, "telegraf.redisqueue") || contains(sql, "telegraf.salt") || contains(sql, "telegraf.os") || contains(sql, "telegraf.features") {
				return &MockRows{rows: [][]interface{}{{"host1", 1}}}, nil
			}
			if contains(sql, "::bigint") || contains(sql, "::int") {
				return &MockRows{rows: [][]interface{}{{"host1", 0}}}, nil
			}
			return &MockRows{rows: [][]interface{}{{"host1", 0.0}}}, nil
		},
	}

	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	srv.DB = mockDb

	pm := NewPostgresMetrics(srv)
	pm.Init(10000, 600)

	ctx := context.Background()
	node := &model.Node{
		Id:               "host1",
		ConnectionStatus: model.NodeStatusOk,
	}
	pm.UpdateNodeMetrics(ctx, node)

	assert.False(t, raidQueried, "telegraf.raid should not be queried when table does not exist")
	assert.Equal(t, model.NodeStatusUnknown, node.RaidStatus)
}

func TestGenerateDefaultMetricsDashboard(t *testing.T) {
	dash, err := database.GenerateDefaultMetricsDashboard()
	assert.NoError(t, err)
	assert.NotNil(t, dash)
	assert.Len(t, dash.Panels, len(database.DashboardMetricOrder))
	assert.Equal(t, "cpu", dash.Panels[0].ID)
	assert.Equal(t, "metricsCpuUsage", dash.Panels[0].TitleKey)
	assert.Equal(t, "percent", dash.Panels[0].Units)

	var foundSize, foundNet bool
	for _, p := range dash.Panels {
		if p.ID == "elasticsearch_size" {
			assert.Equal(t, "byte", p.Units)
			foundSize = true
		}
		if p.ID == "net" {
			assert.Equal(t, "bits", p.Units)
			foundNet = true
		}
	}
	assert.True(t, foundSize)
	assert.True(t, foundNet)
}

func TestPostgresMetricsModule_Init_DefaultDashboard(t *testing.T) {
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	mod := NewPostgresMetricsModule(srv)

	cfg := make(map[string]interface{})
	err := mod.Init(cfg)
	assert.NoError(t, err)

	// Since MetricsDashboard was empty, Init should have populated it with default dashboard
	dash := srv.Config.ClientParams.GridParams.MetricsDashboard
	assert.NotNil(t, dash)
	assert.Len(t, dash.Panels, len(database.DashboardMetricOrder))
}

func TestPostgresMetricsModule_Init_UnreachableDatabase(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	mod := NewPostgresMetricsModule(nil)
	err = mod.Init(map[string]interface{}{
		"host":     "127.0.0.1",
		"port":     float64(port),
		"database": "so_telegraf",
		"user":     "nobody",
		"password": "nopass",
		"sslMode":  "disable",
	})
	require.NoError(t, err)
	defer mod.Stop()

	require.NotNil(t, mod.telegrafDBConn)
	require.NotNil(t, mod.metricsStore)
	assert.Error(t, mod.telegrafDBConn.Exec(context.Background(), "SELECT 1"))

	// Stopping after an unreachable Init must shut down cleanly, without panicking.
	assert.NoError(t, mod.Stop())
	assert.False(t, mod.IsRunning())
}

// metricsLogCapturer collects entries passed to the apex default logger so
// tests can assert warning text and fields without scraping output.
type metricsLogCapturer struct {
	entries []*log.Entry
}

func (c *metricsLogCapturer) HandleLog(e *log.Entry) error {
	c.entries = append(c.entries, e)
	return nil
}

// captureMetricsLogs redirects the default logger for the duration of fn and
// returns everything it logged.
func captureMetricsLogs(fn func()) []*log.Entry {
	capturer := &metricsLogCapturer{}
	if logger, ok := log.Log.(*log.Logger); ok {
		origHandler, origLevel := logger.Handler, logger.Level
		logger.Handler, logger.Level = capturer, log.DebugLevel
		defer func() { logger.Handler, logger.Level = origHandler, origLevel }()
	}
	fn()
	return capturer.entries
}

// An unreachable metrics database must produce exactly one Warn naming the
// connection failure, with specific fields for troubleshooting, and must not
// fail Init.
func TestPostgresMetricsModule_Init_UnreachableDatabaseLogsWarning(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	mod := NewPostgresMetricsModule(nil)

	var initErr error
	entries := captureMetricsLogs(func() {
		initErr = mod.Init(map[string]interface{}{
			"host":     "127.0.0.1",
			"port":     float64(port),
			"database": "so_telegraf",
			"user":     "nobody",
			"password": "nopass",
			"sslMode":  "disable",
		})
	})
	defer mod.Stop()
	require.NoError(t, initErr)

	var warnings []*log.Entry
	for _, entry := range entries {
		if entry.Message == "postgresmetrics module: failed to connect to metrics database" {
			warnings = append(warnings, entry)
		}
		// The warning must not blame unreachability: bad credentials and TLS
		// errors also land here and are not a network problem.
		assert.NotContains(t, entry.Message, "unreachable")
	}
	require.Len(t, warnings, 1)
	assert.Equal(t, log.WarnLevel, warnings[0].Level)
	assert.Equal(t, "127.0.0.1", warnings[0].Fields.Get("metricsDbHost"))
	assert.Equal(t, port, warnings[0].Fields.Get("metricsDbPort"))
	assert.NotEmpty(t, warnings[0].Fields.Get("error"), "the underlying error must be logged for troubleshooting")
}

// The startup ping must stay bounded so an unresponsive metrics database
// cannot stall SOC startup, while still allowing a healthy database on a
// loaded host time to answer.
func TestPostgresMetricsModule_MetricsDbPingTimeoutBounded(t *testing.T) {
	assert.Greater(t, int64(METRICS_DB_PING_TIMEOUT), int64(0))
	assert.LessOrEqual(t, int64(METRICS_DB_PING_TIMEOUT), int64(30*time.Second))
}

// TestPostgresMetricsModule_Init_InvalidDatabaseConfig verifies that an
// unparsable metrics database configuration is rejected during Init, before
// any connection is attempted.
func TestPostgresMetricsModule_Init_InvalidDatabaseConfig(t *testing.T) {
	mod := NewPostgresMetricsModule(nil)

	err := mod.Init(map[string]interface{}{
		"host":     "127.0.0.1",
		"port":     float64(5432),
		"database": "so_telegraf",
		"user":     "nobody",
		"password": "nopass",
		"sslMode":  "bogus",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to configure metrics database")
	assert.Nil(t, mod.telegrafDBConn)
	assert.Nil(t, mod.metricsStore)
	assert.NoError(t, mod.Stop())
}

// TestPostgresMetricsModule_Init_NoDatabaseHost verifies that Init succeeds
// without a metrics database host and without a server-side DB connection,
// leaving the module safe to stop.
func TestPostgresMetricsModule_Init_NoDatabaseHost(t *testing.T) {
	mod := NewPostgresMetricsModule(nil)

	err := mod.Init(map[string]interface{}{})
	require.NoError(t, err)
	assert.Nil(t, mod.telegrafDBConn)
	assert.Nil(t, mod.metricsStore)
	assert.NoError(t, mod.Stop())
}

func TestPostgresMetricsModule_Start_Stop_EvaluationLoop(t *testing.T) {
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	mod := NewPostgresMetricsModule(srv)
	mod.evaluationInterval = 10 * time.Millisecond

	cfg := make(map[string]interface{})
	err := mod.Init(cfg)
	assert.NoError(t, err)

	assert.False(t, mod.IsRunning())
	err = mod.Start()
	assert.NoError(t, err)
	assert.True(t, mod.IsRunning())

	time.Sleep(50 * time.Millisecond)

	err = mod.Stop()
	assert.NoError(t, err)
	assert.False(t, mod.IsRunning())
}

func TestPostgresMetrics_UpdateNodeMetrics_TrafficMonInDropsPps(t *testing.T) {
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	pm := NewPostgresMetrics(srv)
	pm.Init(600000, 600)
	pm.lastUpdate = time.Now()
	pm.trafficMonInDropsPps = map[string]float64{"host1": 5}

	node := &model.Node{Id: "host1"}
	pm.UpdateNodeMetrics(context.Background(), node)
	assert.Equal(t, 5.0, node.TrafficMonInDropsPps)

	other := &model.Node{Id: "host2", TrafficMonInDropsPps: 7}
	pm.UpdateNodeMetrics(context.Background(), other)
	assert.Equal(t, 7.0, other.TrafficMonInDropsPps)
}

func newCachedPostgresMetrics() *PostgresMetrics {
	pm := NewPostgresMetrics(server.NewFakeAuthorizedServer(make(map[string][]string)))
	pm.Init(600000, 600)
	pm.lastUpdate = time.Now()
	return pm
}

func fillAllCacheMaps(pm *PostgresMetrics, host string) {
	pm.raidStatus[host] = 0
	pm.processStatus[host] = 0
	pm.eventstoreStatus[host] = "green"
	pm.osNeedsRestart[host] = 0
	pm.osUptime[host] = 1
	pm.diskTotalRootGB[host] = 1
	pm.diskUsedRootPct[host] = 1
	pm.diskTotalNsmGB[host] = 1
	pm.diskUsedNsmPct[host] = 1
	pm.cpuIdlePct[host] = 1
	pm.memoryTotalGB[host] = 1
	pm.memoryUsedPct[host] = 1
	pm.swapTotalGB[host] = 1
	pm.swapUsedPct[host] = 1
	pm.pcapDays[host] = 1
	pm.suriLossPct[host] = 1
	pm.zeekLossPct[host] = 1
	pm.captureLossPct[host] = 1
	pm.suriRulesLoaded[host] = 1
	pm.suriRulesFailed[host] = 1
	pm.suriRulesReloadTime[host] = "now"
	pm.suriRulesStatus[host] = "ok"
	pm.redisQueueSize[host] = 1
	pm.diskUsedElasticGB[host] = 1
	pm.highstateAgeSeconds[host] = 1
	pm.fpsEnabled[host] = 0
	pm.lksEnabled[host] = 0
	pm.trafficMonInMbs[host] = 1
	pm.trafficMonInDropsPps[host] = 1
	pm.trafficManInMbs[host] = 1
	pm.trafficManOutMbs[host] = 1
	pm.load1m[host] = 1
	pm.load5m[host] = 1
	pm.load15m[host] = 1
	pm.ioWaitPct[host] = 1
}

func TestPostgresMetrics_HasReported(t *testing.T) {
	pm := newCachedPostgresMetrics()
	pm.pcapDays["sensor1"] = 0.5
	pm.cpuIdlePct["sensor1"] = 90
	pm.cpuIdlePct["not-a-node"] = 90

	sensor := &model.Node{Id: "sensor1", Role: "so-sensor"}
	pm.UpdateNodeMetrics(context.Background(), sensor)
	assert.True(t, pm.HasReported("sensor1", metricKeyPcapRetention))
	assert.True(t, pm.HasReported("sensor1", metricKeyCpuUsed))
	assert.False(t, pm.HasReported("sensor1", metricKeyDiskUsedNsm))
	assert.False(t, pm.HasReported("sensor1", metricKeyRaidStatus))
	assert.False(t, pm.HasReported("sensor1", metricKeyEventstoreStatus))

	absent := &model.Node{Id: "absent", Role: "so-sensor"}
	pm.UpdateNodeMetrics(context.Background(), absent)
	assert.Empty(t, pm.reported["absent"])

	_, recorded := pm.reported["not-a-node"]
	assert.False(t, recorded)
	assert.False(t, pm.HasReported("not-a-node", metricKeyCpuUsed))

	pm.pcapDays = map[string]float64{}
	pm.cpuIdlePct = map[string]float64{}
	pm.UpdateNodeMetrics(context.Background(), sensor)
	assert.True(t, pm.HasReported("sensor1", metricKeyPcapRetention))
	assert.True(t, pm.HasReported("sensor1", metricKeyCpuUsed))
}

func TestPostgresMetrics_HasReported_StatusMaps(t *testing.T) {
	pm := newCachedPostgresMetrics()
	pm.raidStatus["node1"] = 1
	pm.eventstoreStatus["node1"] = "red"

	node1 := &model.Node{Id: "node1"}
	node2 := &model.Node{Id: "node2"}
	pm.UpdateNodeMetrics(context.Background(), node1)
	pm.UpdateNodeMetrics(context.Background(), node2)

	assert.True(t, pm.HasReported("node1", metricKeyRaidStatus))
	assert.True(t, pm.HasReported("node1", metricKeyEventstoreStatus))
	assert.False(t, pm.HasReported("node2", metricKeyRaidStatus))
	assert.False(t, pm.HasReported("node2", metricKeyEventstoreStatus))
	assert.Equal(t, model.NodeStatusUnknown, node2.RaidStatus)
}

func TestPostgresMetrics_HasReported_MonitorTraffic(t *testing.T) {
	roles := map[string]bool{
		"so-eval":       true,
		"so-standalone": true,
		"so-sensor":     true,
		"so-heavynode":  true,
		"so-manager":    false,
		"so-searchnode": false,
		"so-import":     false,
		"so-idh":        false,
	}
	for role, expected := range roles {
		pm := newCachedPostgresMetrics()
		pm.trafficMonInMbs["host"] = 0
		pm.trafficMonInDropsPps["host"] = 0
		pm.trafficManInMbs["host"] = 10
		pm.trafficManOutMbs["host"] = 10

		node := &model.Node{Id: "host", Role: role}
		pm.UpdateNodeMetrics(context.Background(), node)
		assert.Equal(t, expected, pm.HasReported("host", metricKeyTrafficMonIn), role)
		assert.Equal(t, expected, pm.HasReported("host", metricKeyTrafficMonDrops), role)
		assert.True(t, pm.HasReported("host", metricKeyTrafficManIn), role)
		assert.True(t, pm.HasReported("host", metricKeyTrafficManOut), role)
	}
}

func TestPostgresMetrics_HasReported_EveryGatedMetric(t *testing.T) {
	pm := newCachedPostgresMetrics()
	fillAllCacheMaps(pm, "sensor1")

	node := &model.Node{Id: "sensor1", Role: "so-sensor"}
	pm.UpdateNodeMetrics(context.Background(), node)

	for _, info := range defaultAlarmMetrics {
		if info.Scope != model.AlarmMetricScopeNode {
			continue
		}
		for _, key := range append([]string{""}, info.Keys...) {
			_, found, reportedKey := ExtractMetricValue(node, info.Metric, key)
			assert.True(t, found, info.Metric)
			if reportedKey != "" {
				assert.True(t, pm.HasReported(node.Id, reportedKey), "%s/%s", info.Metric, key)
			}
		}
	}
}
