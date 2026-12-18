// Copyright 2026 Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package postgresmetrics_test

import (
	"math"
	"testing"

	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server/modules/postgresmetrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvaluateCondition(t *testing.T) {
	// Numeric comparisons
	assert.True(t, postgresmetrics.EvaluateCondition("gt", "80", 85.5))
	assert.False(t, postgresmetrics.EvaluateCondition("gt", "80", 75.5))
	assert.True(t, postgresmetrics.EvaluateCondition("gte", "80", 80.0))
	assert.True(t, postgresmetrics.EvaluateCondition("lt", "20", 15.0))
	assert.False(t, postgresmetrics.EvaluateCondition("lt", "20", 25.0))
	assert.True(t, postgresmetrics.EvaluateCondition("lte", "20", 20.0))
	assert.True(t, postgresmetrics.EvaluateCondition("eq", "80", 80))
	assert.True(t, postgresmetrics.EvaluateCondition("ne", "80", 85))

	// String comparisons
	assert.True(t, postgresmetrics.EvaluateCondition("eq", "fault", "fault"))
	assert.True(t, postgresmetrics.EvaluateCondition("eq", "FAULT", "fault"))
	assert.False(t, postgresmetrics.EvaluateCondition("eq", "fault", "ok"))
	assert.True(t, postgresmetrics.EvaluateCondition("ne", "ok", "fault"))
	assert.True(t, postgresmetrics.EvaluateCondition("contains", "disk", "disk_used_root"))

	// Boolean comparisons
	assert.True(t, postgresmetrics.EvaluateCondition("eq", "true", true))
	assert.False(t, postgresmetrics.EvaluateCondition("eq", "false", true))

	boolCases := []struct {
		op        string
		threshold string
		actual    bool
		expected  bool
	}{
		{"eq", "1", true, true},
		{"eq", "1", false, false},
		{"eq", "0", true, false},
		{"eq", "0", false, true},
		{"eq", "true", true, true},
		{"eq", "true", false, false},
		{"eq", "false", true, false},
		{"eq", "false", false, true},
		{"ne", "1", true, false},
		{"ne", "1", false, true},
		{"ne", "0", true, true},
		{"ne", "0", false, false},
		{"ne", "true", true, false},
		{"ne", "true", false, true},
		{"ne", "false", true, true},
		{"ne", "false", false, false},
		{"eq", "TRUE", true, true},
		{"ne", "TRUE", true, false},
		{"eq", "yes", true, false},
		{"ne", "yes", true, true},
		{"eq", "t", true, false},
		{"eq", "f", false, false},
		{"ne", "t", true, true},
		{"gt", "false", true, true},
		{"==", "1", true, true},
		{"!=", "0", false, false},
		{"<>", "1", false, true},
	}
	for _, tc := range boolCases {
		assert.Equal(t, tc.expected, postgresmetrics.EvaluateCondition(tc.op, tc.threshold, tc.actual), "%s %s against %v", tc.op, tc.threshold, tc.actual)
	}
}

func TestFormatMetricValue(t *testing.T) {
	// Default precision
	assert.Equal(t, "5.6", postgresmetrics.FormatMetricValue(5.604744403578607, "80"))
	assert.Equal(t, "85.44", postgresmetrics.FormatMetricValue(85.4351, "80"))
	assert.Equal(t, "100", postgresmetrics.FormatMetricValue(99.999, "80"))
	assert.Equal(t, "86400", postgresmetrics.FormatMetricValue(float64(86400), "80"))
	assert.Equal(t, "0", postgresmetrics.FormatMetricValue(0.001, "80"))
	assert.Equal(t, "0", postgresmetrics.FormatMetricValue(-0.001, "80"))
	assert.Equal(t, "-1.5", postgresmetrics.FormatMetricValue(-1.5, "0"))
	assert.Equal(t, "2.5", postgresmetrics.FormatMetricValue(float32(2.5), "0"))
	assert.Equal(t, "85.44", postgresmetrics.FormatMetricValue(85.4351, "80.5"))
	assert.Equal(t, "85.44", postgresmetrics.FormatMetricValue(85.4351, "fault"))
	assert.Equal(t, "85.44", postgresmetrics.FormatMetricValue(85.4351, ""))

	// One more place than the threshold, when that exceeds the default
	assert.Equal(t, "85.441", postgresmetrics.FormatMetricValue(85.441, "85.44"))
	assert.Equal(t, "0.0014", postgresmetrics.FormatMetricValue(0.00144, "0.001"))
	assert.Equal(t, "85.4351", postgresmetrics.FormatMetricValue(85.4351, " 85.4350 "))
	assert.Equal(t, "85.5", postgresmetrics.FormatMetricValue(85.5, "85.4350"))

	// Exponent thresholds count the places of their expanded form
	assert.Equal(t, "0.0012", postgresmetrics.FormatMetricValue(0.0012, "1e-3"))
	assert.Equal(t, "1500.25", postgresmetrics.FormatMetricValue(1500.254, "1.5e3"))

	// Extra places when the value differs from the threshold but would render equal to it
	assert.Equal(t, "80.004", postgresmetrics.FormatMetricValue(80.004, "80"))
	assert.Equal(t, "99.999", postgresmetrics.FormatMetricValue(99.999, "100"))
	assert.Equal(t, "0.001", postgresmetrics.FormatMetricValue(0.001, "0"))
	assert.Equal(t, "-0.001", postgresmetrics.FormatMetricValue(-0.001, "0"))
	assert.Equal(t, "85.44001", postgresmetrics.FormatMetricValue(85.44001, "85.44"))
	assert.Equal(t, "80", postgresmetrics.FormatMetricValue(float64(80), "80"))
	assert.Equal(t, "85.44", postgresmetrics.FormatMetricValue(85.4351, "NaN"))

	// Non-finite and non-float values
	assert.Equal(t, "NaN", postgresmetrics.FormatMetricValue(math.NaN(), "80"))
	assert.Equal(t, "+Inf", postgresmetrics.FormatMetricValue(math.Inf(1), "80"))
	assert.Equal(t, "fault", postgresmetrics.FormatMetricValue("fault", "fault"))
	assert.Equal(t, "42", postgresmetrics.FormatMetricValue(42, "80"))
	assert.Equal(t, "<nil>", postgresmetrics.FormatMetricValue(nil, "80"))
}

func TestExtractMetricValue(t *testing.T) {
	node := &model.Node{
		Id:              "node-1",
		CpuUsedPct:      75.5,
		MemoryUsedPct:   60.0,
		Load1m:          1.5,
		Load5m:          2.0,
		Load15m:         2.5,
		SwapUsedPct:     10.0,
		IoWaitPct:       0.5,
		DiskUsedRootPct: 45.0,
		DiskUsedNsmPct:  80.0,
		Status:          "ok",
		ProcessStatus:   "fault",
		OsNeedsRestart:  1,
	}

	val, found, _ := postgresmetrics.ExtractMetricValue(node, "cpu", "")
	assert.True(t, found)
	assert.Equal(t, 75.5, val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "memory", "")
	assert.True(t, found)
	assert.Equal(t, 60.0, val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "load", "load5")
	assert.True(t, found)
	assert.Equal(t, 2.0, val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "disk", "disk_used_nsm")
	assert.True(t, found)
	assert.Equal(t, 80.0, val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "node_status", "")
	assert.True(t, found)
	assert.Equal(t, "ok", val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "process_status", "")
	assert.True(t, found)
	assert.Equal(t, "fault", val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "os_needs_restart", "")
	assert.True(t, found)
	assert.Equal(t, true, val)

	node.SuriRulesLoaded = 100
	node.SuriRulesFailed = 5
	node.SuriRulesStatus = "ok"
	node.SuriRulesReloadTime = "2026-09-28"
	node.HighstateAgeSeconds = 300
	node.GmdEnabled = 1
	node.LksEnabled = 1
	node.FpsEnabled = 1
	node.DiskUsedInfluxDbGB = 2.5

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "suri_rules_loaded", "")
	assert.True(t, found)
	assert.Equal(t, float64(100), val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "suri_rules_failed", "")
	assert.True(t, found)
	assert.Equal(t, float64(5), val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "suri_rules_status", "")
	assert.True(t, found)
	assert.Equal(t, "ok", val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "suri_rules_reload_time", "")
	assert.True(t, found)
	assert.Equal(t, "2026-09-28", val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "highstate_age", "")
	assert.True(t, found)
	assert.Equal(t, float64(300), val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "gmd_enabled", "")
	assert.True(t, found)
	assert.Equal(t, true, val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "lks_enabled", "")
	assert.True(t, found)
	assert.Equal(t, true, val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "fps_enabled", "")
	assert.True(t, found)
	assert.Equal(t, true, val)

	val, found, _ = postgresmetrics.ExtractMetricValue(node, "influxdb_size", "")
	assert.True(t, found)
	assert.Equal(t, 2.5, val)

	_, found, _ = postgresmetrics.ExtractMetricValue(node, "unknown_metric", "")
	assert.False(t, found)
}

func TestIsContainerMetric(t *testing.T) {
	assert.True(t, postgresmetrics.IsContainerMetric("container_cpu"))
	assert.True(t, postgresmetrics.IsContainerMetric("container_mem"))
	assert.True(t, postgresmetrics.IsContainerMetric("container_net_in"))
	assert.True(t, postgresmetrics.IsContainerMetric("container_uptime"))
	assert.False(t, postgresmetrics.IsContainerMetric("cpu"))
	assert.False(t, postgresmetrics.IsContainerMetric("memory"))
}

func TestDefaultAlarmMetrics(t *testing.T) {
	metrics := postgresmetrics.DefaultAlarmMetrics()
	assert.NotEmpty(t, metrics)

	info, found := postgresmetrics.GetAlarmMetricInfo("cpu")
	assert.True(t, found)
	assert.NotNil(t, info)
	assert.Equal(t, "cpu", info.Metric)
	assert.Equal(t, "numeric", info.Type)
	assert.Equal(t, "node", info.Scope)

	info, found = postgresmetrics.GetAlarmMetricInfo("container_cpu")
	assert.True(t, found)
	assert.NotNil(t, info)
	assert.Equal(t, "container_cpu", info.Metric)
	assert.Equal(t, "container", info.Scope)

	_, found = postgresmetrics.GetAlarmMetricInfo("non_existent_metric")
	assert.False(t, found)

	_, found = postgresmetrics.GetAlarmMetricInfo("failed_events")
	assert.False(t, found)

	info, found = postgresmetrics.GetAlarmMetricInfo("eps")
	assert.True(t, found)
	assert.Equal(t, []string{"consumption_eps"}, info.Keys)
	assert.Equal(t, []string{"metricsConsumptionEps"}, info.LabelKeys)
}

func TestLookupAlarmMetric(t *testing.T) {
	info, found := postgresmetrics.LookupAlarmMetric("disk", "")
	require.True(t, found)
	assert.Equal(t, "disk", info.Metric)

	_, found = postgresmetrics.LookupAlarmMetric("disk", "disk_used_nsm")
	assert.True(t, found)

	// The evaluator matches spelling exactly, so these never evaluate.
	for _, test := range [][2]string{{"Disk", ""}, {" disk", ""}, {"disk", "DISK_USED_NSM"}, {"disk", "cpu_used"}, {"non_existent_metric", ""}} {
		_, found = postgresmetrics.LookupAlarmMetric(test[0], test[1])
		assert.False(t, found, test)
	}
}

func TestAlarmOperatorsFor(t *testing.T) {
	assert.Equal(t, []string{"gt", "gte", "lt", "lte", "eq", "ne"}, postgresmetrics.AlarmOperatorsFor(model.AlarmMetricTypeNumeric))
	assert.Equal(t, []string{"eq", "ne", "contains"}, postgresmetrics.AlarmOperatorsFor(model.AlarmMetricTypeString))
	assert.Equal(t, []string{"eq", "ne"}, postgresmetrics.AlarmOperatorsFor(model.AlarmMetricTypeBool))
}

func TestValidateAlarmThreshold(t *testing.T) {
	// Numeric
	assert.NoError(t, postgresmetrics.ValidateAlarmThreshold("cpu", "80"))
	assert.NoError(t, postgresmetrics.ValidateAlarmThreshold("cpu", "80.5"))
	assert.Error(t, postgresmetrics.ValidateAlarmThreshold("cpu", "80%"))
	assert.Error(t, postgresmetrics.ValidateAlarmThreshold("cpu", "invalid"))
	assert.Error(t, postgresmetrics.ValidateAlarmThreshold("cpu", ""))

	// Boolean
	assert.NoError(t, postgresmetrics.ValidateAlarmThreshold("os_needs_restart", "true"))
	assert.NoError(t, postgresmetrics.ValidateAlarmThreshold("os_needs_restart", "false"))
	assert.NoError(t, postgresmetrics.ValidateAlarmThreshold("os_needs_restart", "1"))
	assert.NoError(t, postgresmetrics.ValidateAlarmThreshold("os_needs_restart", "0"))
	assert.Error(t, postgresmetrics.ValidateAlarmThreshold("os_needs_restart", "maybe"))
	assert.Error(t, postgresmetrics.ValidateAlarmThreshold("os_needs_restart", "80"))

	// String
	assert.NoError(t, postgresmetrics.ValidateAlarmThreshold("node_status", "fault"))
	assert.NoError(t, postgresmetrics.ValidateAlarmThreshold("node_status", "OK"))
	assert.Error(t, postgresmetrics.ValidateAlarmThreshold("node_status", ""))
}

func TestValidateAlarmOperator(t *testing.T) {
	for _, metric := range []string{"os_needs_restart", "gmd_enabled", "lks_enabled", "fps_enabled"} {
		for _, op := range []string{"eq", "ne", "==", "!="} {
			assert.NoError(t, postgresmetrics.ValidateAlarmOperator(metric, op), "%s %s", metric, op)
		}
		for _, op := range []string{"gt", "gte", "lt", "lte", "contains"} {
			assert.Error(t, postgresmetrics.ValidateAlarmOperator(metric, op), "%s %s", metric, op)
		}
	}

	assert.NoError(t, postgresmetrics.ValidateAlarmOperator("cpu", "gt"))
	assert.NoError(t, postgresmetrics.ValidateAlarmOperator("non_existent_metric", "gt"))

	assert.Error(t, postgresmetrics.ValidateAlarmOperator("OS_NEEDS_RESTART", "gt"))
	assert.NoError(t, postgresmetrics.ValidateAlarmOperator(" GMD_ENABLED ", "eq"))
}

func TestNormalizeAlarmThreshold(t *testing.T) {
	assert.Equal(t, "true", postgresmetrics.NormalizeAlarmThreshold("os_needs_restart", "1"))
	assert.Equal(t, "true", postgresmetrics.NormalizeAlarmThreshold("os_needs_restart", " 1 "))
	assert.Equal(t, "false", postgresmetrics.NormalizeAlarmThreshold("os_needs_restart", "0"))
	assert.Equal(t, "true", postgresmetrics.NormalizeAlarmThreshold("os_needs_restart", "true"))
	assert.Equal(t, "true", postgresmetrics.NormalizeAlarmThreshold("os_needs_restart", " true "))
	assert.Equal(t, "false", postgresmetrics.NormalizeAlarmThreshold("os_needs_restart", "false\n"))

	assert.Equal(t, "1", postgresmetrics.NormalizeAlarmThreshold("cpu", "1"))
	assert.Equal(t, " 5 ", postgresmetrics.NormalizeAlarmThreshold("cpu", " 5 "))
}

func TestPrepareAlarm(t *testing.T) {
	alarm := &model.Alarm{Name: "Restart", Metric: "os_needs_restart", Operator: "==", Threshold: "1", Severity: "high"}
	assert.NoError(t, postgresmetrics.PrepareAlarm(alarm))
	assert.Equal(t, "eq", alarm.Operator)
	assert.Equal(t, "true", alarm.Threshold)

	alarm = &model.Alarm{Name: "Restart", Metric: "os_needs_restart", Operator: "gt", Threshold: "1", Severity: "high"}
	assert.EqualError(t, postgresmetrics.PrepareAlarm(alarm), "alarm operator must be equals or not equals for a boolean metric")

	alarm = &model.Alarm{Name: "CPU", Metric: "cpu", Operator: "gt", Threshold: "high", Severity: "high"}
	assert.EqualError(t, postgresmetrics.PrepareAlarm(alarm), "alarm threshold must be a valid number")

	alarm = &model.Alarm{Name: "Restart", Metric: "os_needs_restart", Operator: "gt", Threshold: "maybe", Severity: "high"}
	assert.EqualError(t, postgresmetrics.PrepareAlarm(alarm), "alarm threshold must be a boolean value (true/false)")

	alarm = &model.Alarm{Name: "Restart", Metric: "os_needs_restart", Operator: "eq", Threshold: "TRUE", Severity: "high"}
	assert.EqualError(t, postgresmetrics.PrepareAlarm(alarm), "alarm threshold must be a boolean value (true/false)")
}

func TestNetDropsMetric(t *testing.T) {
	info, found := postgresmetrics.GetAlarmMetricInfo("net_drops")
	assert.True(t, found)
	assert.Equal(t, "pps", info.Units)

	val, found, _ := postgresmetrics.ExtractMetricValue(&model.Node{TrafficMonInDropsPps: 12.5, TrafficMonInMbs: 3}, "net_drops", "traffic_mon_drops")
	assert.True(t, found)
	assert.Equal(t, 12.5, val)
}

func TestExtractMetricValue_ReportedKey(t *testing.T) {
	node := &model.Node{
		DiskUsedRootPct:  45,
		DiskUsedNsmPct:   80,
		SuriLossPct:      1,
		ZeekLossPct:      2,
		Load1m:           1.5,
		Load5m:           2,
		Load15m:          2.5,
		TrafficMonInMbs:  3,
		TrafficManInMbs:  4,
		TrafficManOutMbs: 5,
		ConsumptionEps:   12,
	}

	tests := []struct {
		metric      string
		key         string
		expectedVal any
		expectedKey string
	}{
		{"cpu", "", 0.0, "cpu_used"},
		{"cpu", "anything", 0.0, "cpu_used"},
		{"memory", "", 0.0, "memory_used"},
		{"swap", "", 0.0, "swap_used"},
		{"io_wait", "", 0.0, "io_wait"},
		{"system_uptime", "", 0.0, "system_uptime"},
		{"elasticsearch_size", "", 0.0, "elasticsearch_size"},
		{"influxdb_size", "", 0.0, "influxdb_size"},
		{"redis_queue", "", 0.0, "redis_queue"},
		{"pcap_retention", "", 0.0, "pcap_retention"},
		{"capture_loss", "", 0.0, "zeek_capture_loss"},
		{"net_drops", "", 0.0, "traffic_mon_drops"},
		{"raid_status", "", "", "raidStatus"},
		{"eventstore_status", "", "", "eventstoreStatus"},
		{"os_needs_restart", "", false, "osNeedsRestart"},
		{"suri_rules_loaded", "", 0.0, "suriRulesLoaded"},
		{"suri_rules_failed", "", 0.0, "suriRulesFailed"},
		{"suri_rules_status", "", "", "suriRulesStatus"},
		{"suri_rules_reload_time", "", "", "suriRulesReloadTime"},
		{"highstate_age", "", 0.0, "highstateAgeSeconds"},
		{"lks_enabled", "", false, "lksEnabled"},
		{"fps_enabled", "", false, "fpsEnabled"},
		{"disk", "disk_used_root", 45.0, "disk_used_root"},
		{"disk", "disk_used_nsm", 80.0, "disk_used_nsm"},
		{"disk", "", 45.0, "disk_used_root"},
		{"disk", "unknown", 45.0, "disk_used_root"},
		{"loss", "suricata_loss", 1.0, "suricata_loss"},
		{"loss", "zeek_loss", 2.0, "zeek_loss"},
		{"loss", "", 1.0, "suricata_loss"},
		{"loss", "unknown", 1.0, "suricata_loss"},
		{"load", "load1", 1.5, "load1"},
		{"load", "load5", 2.0, "load5"},
		{"load", "load15", 2.5, "load15"},
		{"load", "", 1.5, "load1"},
		{"load", "unknown", 1.5, "load1"},
		{"net", "traffic_man_in", 4.0, "traffic_man_in"},
		{"net", "traffic_man_out", 5.0, "traffic_man_out"},
		{"net", "traffic_mon_in", 3.0, "traffic_mon_in"},
		{"net", "", 3.0, "traffic_mon_in"},
		{"net", "unknown", 3.0, "traffic_mon_in"},
		{"node_status", "", "", ""},
		{"connection_status", "", "", ""},
		{"process_status", "", "", ""},
		{"eps", "", 12.0, "consumption_eps"},
		{"eps", "consumption_eps", 12.0, "consumption_eps"},
		{"gmd_enabled", "", false, ""},
	}

	for _, test := range tests {
		val, found, key := postgresmetrics.ExtractMetricValue(node, test.metric, test.key)
		assert.True(t, found, test.metric)
		assert.Equal(t, test.expectedVal, val, "%s/%s", test.metric, test.key)
		assert.Equal(t, test.expectedKey, key, "%s/%s", test.metric, test.key)
	}

	_, found, key := postgresmetrics.ExtractMetricValue(nil, "cpu", "")
	assert.False(t, found)
	assert.Empty(t, key)

	_, found, key = postgresmetrics.ExtractMetricValue(node, "unknown_metric", "")
	assert.False(t, found)
	assert.Empty(t, key)

	for _, removed := range [][2]string{{"eps", "production_eps"}, {"failed_events", ""}, {"failed_events", "failed_events"}} {
		val, found, key := postgresmetrics.ExtractMetricValue(node, removed[0], removed[1])
		assert.False(t, found, "%s/%s", removed[0], removed[1])
		assert.Nil(t, val)
		assert.Empty(t, key)
	}
}
