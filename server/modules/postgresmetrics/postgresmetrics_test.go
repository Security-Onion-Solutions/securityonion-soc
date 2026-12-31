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
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/security-onion-solutions/securityonion-soc/db"
	"github.com/security-onion-solutions/securityonion-soc/licensing"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/server/modules/postgresmetrics/database"
	"github.com/stretchr/testify/assert"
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
	assert.True(t, pm.ManagerIngestEnabled())

	pm.Init(10000, 600, false)
	assert.Equal(t, 10000, pm.cacheExpirationMs)
	assert.Equal(t, 600, pm.maxMetricAgeSeconds)
	assert.False(t, pm.ManagerIngestEnabled())

	pm.Init(10000, 600, true)
	assert.True(t, pm.ManagerIngestEnabled())
}

func TestPostgresMetricsModule_Init_ManagerIngestEnabled(t *testing.T) {
	mod := NewPostgresMetricsModule(server.NewFakeAuthorizedServer(make(map[string][]string)))
	assert.NoError(t, mod.Init(map[string]interface{}{}))
	assert.True(t, mod.metrics.ManagerIngestEnabled())

	mod = NewPostgresMetricsModule(server.NewFakeAuthorizedServer(make(map[string][]string)))
	assert.NoError(t, mod.Init(map[string]interface{}{"managerIngestEnabled": false}))
	assert.False(t, mod.metrics.ManagerIngestEnabled())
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
	pm.Init(10000, 600, true)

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
				if contains(sql, "tag.tags->>'stage'") {
					return &MockRows{rows: [][]interface{}{{"host1", 150}}}, nil
				}
				return &MockRows{rows: [][]interface{}{{"host1", 150}, {"recv1", 40}}}, nil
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
			if contains(sql, "telegraf.pcapage") || contains(sql, "telegraf.suridrop") || contains(sql, "telegraf.zeekdrop") || contains(sql, "telegraf.zeekcaptureloss") || contains(sql, "telegraf.elasticsearch_indices") || contains(sql, "telegraf.influxsize") {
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
	pm.Init(10000, 600, true)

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
	assert.Equal(t, 150, node.ConsumptionEps)
	assert.True(t, pm.HasReported("host1", metricKeyConsumptionEps))

	receiver := &model.Node{Id: "recv1", Role: "so-receiver"}
	pm.UpdateNodeMetrics(ctx, receiver)
	assert.Equal(t, 40, receiver.ConsumptionEps)
	assert.True(t, pm.HasReported("recv1", metricKeyConsumptionEps))
	assert.Equal(t, 150, pm.GetGridEps(ctx))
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
		pm.Init(10000, 600, true)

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
			pm.Init(10000, 600, true)

			node := &model.Node{
				Id:               "host1",
				ConnectionStatus: model.NodeStatusOk,
			}
			pm.UpdateNodeMetrics(context.Background(), node)

			assert.Equal(t, tt.expectedStatus, licensing.GetStatus())
		})
	}
}

func TestPostgresMetrics_UpdateCache_MissingRaidTable(t *testing.T) {
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	srv.DB = &MockDB{
		QueryFunc: func(sql string, args ...interface{}) (db.Rows, error) {
			if contains(sql, "telegraf.raid") {
				return nil, &pgconn.PgError{Code: "42P01"}
			}
			return &MockRows{}, nil
		},
	}

	pm := NewPostgresMetrics(srv)
	pm.Init(10000, 600, true)
	pm.raidStatus = map[string]int{"host1": 0}

	node := &model.Node{Id: "host1"}
	pm.UpdateNodeMetrics(context.Background(), node)

	assert.NotNil(t, pm.raidStatus)
	assert.Empty(t, pm.raidStatus)
	assert.Equal(t, model.NodeStatusUnknown, node.RaidStatus)
}

func TestPostgresMetrics_UpdateCache_FailedNetworkRatesKeepsTraffic(t *testing.T) {
	failing := true
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	srv.DB = &MockDB{
		QueryFunc: func(sql string, args ...interface{}) (db.Rows, error) {
			if failing && (contains(sql, "telegraf.node_config") || contains(sql, "telegraf.net")) {
				return nil, errors.New("traffic query failed")
			}
			return &MockRows{}, nil
		},
	}

	pm := NewPostgresMetrics(srv)
	pm.Init(0, 600, true)
	pm.trafficMonInMbs["host1"] = 3
	pm.trafficMonInDropsPps["host1"] = 4
	pm.trafficManInMbs["host1"] = 5
	pm.trafficManOutMbs["host1"] = 6

	sensor := &model.Node{Id: "host1", Role: "so-sensor"}
	pm.UpdateNodeMetrics(context.Background(), sensor)
	assert.Equal(t, 3.0, sensor.TrafficMonInMbs)
	assert.Equal(t, 4.0, sensor.TrafficMonInDropsPps)
	assert.Equal(t, 5.0, sensor.TrafficManInMbs)
	assert.Equal(t, 6.0, sensor.TrafficManOutMbs)
	assert.Equal(t, 3.0, pm.trafficMonInMbs["host1"])
	assert.True(t, pm.HasReported("host1", metricKeyTrafficMonIn))
	assert.True(t, pm.HasReported("host1", metricKeyTrafficManIn))

	absent := &model.Node{Id: "host2", Role: "so-sensor", TrafficMonInMbs: 9, TrafficMonInDropsPps: 9, TrafficManInMbs: 9, TrafficManOutMbs: 9}
	pm.UpdateNodeMetrics(context.Background(), absent)
	assert.Equal(t, 0.0, absent.TrafficMonInMbs)
	assert.Equal(t, 0.0, absent.TrafficMonInDropsPps)
	assert.Equal(t, 0.0, absent.TrafficManInMbs)
	assert.Equal(t, 0.0, absent.TrafficManOutMbs)

	failing = false
	pm.UpdateNodeMetrics(context.Background(), sensor)
	assert.Equal(t, 0.0, sensor.TrafficMonInMbs)
	assert.Equal(t, 0.0, sensor.TrafficMonInDropsPps)
	assert.Equal(t, 0.0, sensor.TrafficManInMbs)
	assert.Equal(t, 0.0, sensor.TrafficManOutMbs)
	assert.NotContains(t, pm.trafficMonInMbs, "host1")
}

func TestPostgresMetrics_UpdateCache_FailedQueryKeepsPreviousValues(t *testing.T) {
	failing := true
	srv := server.NewFakeAuthorizedServer(make(map[string][]string))
	srv.DB = &MockDB{
		QueryFunc: func(sql string, args ...interface{}) (db.Rows, error) {
			if failing {
				return nil, errors.New("connection reset")
			}
			return &MockRows{}, nil
		},
	}

	pm := NewPostgresMetrics(srv)
	pm.Init(0, 600, true)
	fillAllCacheMaps(pm, "host1")
	pm.searchConsumptionEps["host1"] = 1

	node := &model.Node{Id: "host1"}
	pm.UpdateNodeMetrics(context.Background(), node)
	assert.Equal(t, 0, pm.raidStatus["host1"])
	assert.Contains(t, pm.raidStatus, "host1")
	assert.Equal(t, 1, pm.consumptionEps["host1"])
	assert.Equal(t, 1, pm.searchConsumptionEps["host1"])
	assert.Equal(t, "ok", pm.suriRulesStatus["host1"])
	assert.Equal(t, 99.0, node.CpuUsedPct)
	assert.Equal(t, 1, node.ConsumptionEps)
	assert.Equal(t, model.NodeStatusOk, node.RaidStatus)

	failing = false
	pm.UpdateNodeMetrics(context.Background(), node)
	assert.Empty(t, pm.raidStatus)
	assert.Empty(t, pm.consumptionEps)
	assert.Empty(t, pm.searchConsumptionEps)
	assert.Empty(t, pm.suriRulesStatus)
	assert.Empty(t, pm.cpuIdlePct)
	assert.Equal(t, 0.0, node.CpuUsedPct)
	assert.Equal(t, 0, node.ConsumptionEps)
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
	pm.Init(600000, 600, true)
	pm.lastUpdate = time.Now()
	pm.trafficMonInDropsPps = map[string]float64{"host1": 5}

	node := &model.Node{Id: "host1"}
	pm.UpdateNodeMetrics(context.Background(), node)
	assert.Equal(t, 5.0, node.TrafficMonInDropsPps)

	other := &model.Node{Id: "host2", TrafficMonInDropsPps: 7}
	pm.UpdateNodeMetrics(context.Background(), other)
	assert.Equal(t, 0.0, other.TrafficMonInDropsPps)
}

func newCachedPostgresMetrics() *PostgresMetrics {
	pm := NewPostgresMetrics(server.NewFakeAuthorizedServer(make(map[string][]string)))
	pm.Init(600000, 600, true)
	pm.lastUpdate = time.Now()
	return pm
}

func fillAllCacheMaps(pm *PostgresMetrics, host string) {
	pm.raidStatus[host] = 0
	pm.processStatus[host] = 0
	pm.eventstoreStatus[host] = "green"
	pm.consumptionEps[host] = 1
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
	pm.diskUsedInfluxDbGB[host] = 1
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
	assert.Equal(t, 0.0, sensor.PcapDays)
	assert.Equal(t, 0.0, sensor.CpuUsedPct)
}

func TestPostgresMetrics_UpdateNodeMetrics_StaleValuesReadZero(t *testing.T) {
	pm := newCachedPostgresMetrics()
	fillAllCacheMaps(pm, "sensor1")
	pm.processJson["sensor1"] = "{}"

	sensor := &model.Node{Id: "sensor1", Role: "so-sensor"}
	pm.UpdateNodeMetrics(context.Background(), sensor)
	assert.Equal(t, 1, sensor.ConsumptionEps)
	assert.Equal(t, 99.0, sensor.CpuUsedPct)

	absent := &model.Node{
		Id:                   "absent",
		Role:                 "so-sensor",
		OsUptimeSeconds:      5,
		DiskTotalRootGB:      5,
		DiskUsedRootPct:      5,
		DiskTotalNsmGB:       5,
		DiskUsedNsmPct:       5,
		CpuUsedPct:           5,
		MemoryTotalGB:        5,
		MemoryUsedPct:        5,
		SwapTotalGB:          5,
		SwapUsedPct:          5,
		PcapDays:             5,
		SuriLossPct:          5,
		ZeekLossPct:          5,
		CaptureLossPct:       5,
		SuriRulesLoaded:      5,
		SuriRulesFailed:      5,
		SuriRulesReloadTime:  "then",
		SuriRulesStatus:      "ok",
		ConsumptionEps:       5,
		RedisQueueSize:       5,
		DiskUsedElasticGB:    5,
		DiskUsedInfluxDbGB:   5,
		HighstateAgeSeconds:  5,
		OsNeedsRestart:       1,
		FpsEnabled:           1,
		LksEnabled:           1,
		TrafficMonInMbs:      5,
		TrafficMonInDropsPps: 5,
		TrafficManInMbs:      5,
		TrafficManOutMbs:     5,
		Load1m:               5,
		Load5m:               5,
		Load15m:              5,
		IoWaitPct:            5,
		ProcessJson:          "{}",
	}
	pm.UpdateNodeMetrics(context.Background(), absent)
	assert.Equal(t, model.Node{
		Id:                       "absent",
		Role:                     "so-sensor",
		RaidStatus:               model.NodeStatusUnknown,
		ProcessStatus:            model.NodeStatusUnknown,
		EventstoreStatus:         model.NodeStatusUnknown,
		HistoricalMetricsEnabled: true,
		Status:                   absent.Status,
	}, *absent)
	assert.Empty(t, pm.reported["absent"])

	pm.consumptionEps = map[string]int{}
	pm.cpuIdlePct = map[string]float64{}
	pm.UpdateNodeMetrics(context.Background(), sensor)
	assert.Equal(t, 0, sensor.ConsumptionEps)
	assert.Equal(t, 0.0, sensor.CpuUsedPct)
	assert.True(t, pm.HasReported("sensor1", metricKeyConsumptionEps))
	assert.True(t, pm.HasReported("sensor1", metricKeyCpuUsed))
}

func TestCopyCachedValue(t *testing.T) {
	pm := newCachedPostgresMetrics()
	values := map[string]int{"host1": 7}

	dst := 3
	assert.True(t, copyCachedValue(pm, values, "host1", &dst, metricKeyRedisQueue))
	assert.Equal(t, 7, dst)
	assert.True(t, pm.reported["host1"][metricKeyRedisQueue])

	dst = 3
	assert.False(t, copyCachedValue(pm, values, "host2", &dst, metricKeyRedisQueue))
	assert.Equal(t, 0, dst)
	assert.Empty(t, pm.reported["host2"])

	assert.True(t, copyCachedValue(pm, values, "host1", &dst, ""))
	assert.Equal(t, 7, dst)
	assert.Len(t, pm.reported["host1"], 1)
}

func TestRefreshCache(t *testing.T) {
	cache := map[string]string{"host1": "old"}

	refreshCache(&cache)(nil, errors.New("query failed"))
	assert.Equal(t, map[string]string{"host1": "old"}, cache)

	refreshCache(&cache)(map[string]string{}, nil)
	assert.NotNil(t, cache)
	assert.Empty(t, cache)

	refreshCache(&cache)(map[string]string{"host2": "new"}, nil)
	assert.Equal(t, map[string]string{"host2": "new"}, cache)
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
