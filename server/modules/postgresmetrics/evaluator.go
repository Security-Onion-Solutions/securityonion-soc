// Copyright 2026 Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package postgresmetrics

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/security-onion-solutions/securityonion-soc/model"
)

const (
	metricKeyCpuUsed             = "cpu_used"
	metricKeyMemoryUsed          = "memory_used"
	metricKeyLoad1               = "load1"
	metricKeyLoad5               = "load5"
	metricKeyLoad15              = "load15"
	metricKeySwapUsed            = "swap_used"
	metricKeyIoWait              = "io_wait"
	metricKeyDiskUsedRoot        = "disk_used_root"
	metricKeyDiskUsedNsm         = "disk_used_nsm"
	metricKeySystemUptime        = "system_uptime"
	metricKeyElasticsearchSize   = "elasticsearch_size"
	metricKeyInfluxdbSize        = "influxdb_size"
	metricKeyRedisQueue          = "redis_queue"
	metricKeyPcapRetention       = "pcap_retention"
	metricKeySuricataLoss        = "suricata_loss"
	metricKeyZeekLoss            = "zeek_loss"
	metricKeyZeekCaptureLoss     = "zeek_capture_loss"
	metricKeyTrafficManIn        = "traffic_man_in"
	metricKeyTrafficManOut       = "traffic_man_out"
	metricKeyTrafficMonIn        = "traffic_mon_in"
	metricKeyTrafficMonDrops     = "traffic_mon_drops"
	metricKeyRaidStatus          = "raidStatus"
	metricKeyEventstoreStatus    = "eventstoreStatus"
	metricKeyOsNeedsRestart      = "osNeedsRestart"
	metricKeySuriRulesLoaded     = "suriRulesLoaded"
	metricKeySuriRulesFailed     = "suriRulesFailed"
	metricKeySuriRulesStatus     = "suriRulesStatus"
	metricKeySuriRulesReloadTime = "suriRulesReloadTime"
	metricKeyHighstateAge        = "highstateAgeSeconds"
	metricKeyLksEnabled          = "lksEnabled"
	metricKeyFpsEnabled          = "fpsEnabled"
	metricKeyConsumptionEps      = "consumption_eps"
)

var defaultAlarmMetrics = []model.AlarmMetricInfo{
	{Metric: "cpu", TitleKey: "metricsCpuUsage", Keys: []string{metricKeyCpuUsed}, LabelKeys: []string{"cpuUsageAbbr"}, Type: model.AlarmMetricTypeNumeric, Units: "percent", Scope: model.AlarmMetricScopeNode},
	{Metric: "memory", TitleKey: "metricsMemUsage", Keys: []string{metricKeyMemoryUsed}, LabelKeys: []string{"memUsageAbbr"}, Type: model.AlarmMetricTypeNumeric, Units: "percent", Scope: model.AlarmMetricScopeNode},
	{Metric: "load", TitleKey: "metricsLoadAverage", Keys: []string{metricKeyLoad1, metricKeyLoad5, metricKeyLoad15}, LabelKeys: []string{"metricsLoad1", "metricsLoad5", "metricsLoad15"}, Type: model.AlarmMetricTypeNumeric, Scope: model.AlarmMetricScopeNode},
	{Metric: "swap", TitleKey: "swapUsage", Keys: []string{metricKeySwapUsed}, LabelKeys: []string{"swapUsage"}, Type: model.AlarmMetricTypeNumeric, Units: "percent", Scope: model.AlarmMetricScopeNode},
	{Metric: "io_wait", TitleKey: "metricsIoWait", Keys: []string{metricKeyIoWait}, LabelKeys: []string{"metricsIoWait"}, Type: model.AlarmMetricTypeNumeric, Units: "percent", Scope: model.AlarmMetricScopeNode},
	{Metric: "disk", TitleKey: "metricsDiskUsage", Keys: []string{metricKeyDiskUsedRoot, metricKeyDiskUsedNsm}, LabelKeys: []string{"diskUsageRootAbbr", "diskUsageNsmAbbr"}, Type: model.AlarmMetricTypeNumeric, Units: "percent", Scope: model.AlarmMetricScopeNode},
	{Metric: "system_uptime", TitleKey: "metricsSystemUptime", Keys: []string{metricKeySystemUptime}, LabelKeys: []string{"metricsUptimeDays"}, Type: model.AlarmMetricTypeNumeric, Units: "seconds", Scope: model.AlarmMetricScopeNode},
	{Metric: "elasticsearch_size", TitleKey: "metricsElasticsearchSize", Keys: []string{metricKeyElasticsearchSize}, LabelKeys: []string{"metricsStorageSize"}, Type: model.AlarmMetricTypeNumeric, Units: "gb", Scope: model.AlarmMetricScopeNode},
	{Metric: "influxdb_size", TitleKey: "diskUsageInfluxDb", Keys: []string{metricKeyInfluxdbSize}, LabelKeys: []string{"metricsStorageSize"}, Type: model.AlarmMetricTypeNumeric, Units: "gb", Scope: model.AlarmMetricScopeNode},
	{Metric: "redis_queue", TitleKey: "metricsRedisQueue", Keys: []string{metricKeyRedisQueue}, LabelKeys: []string{"metricsQueueSize"}, Type: model.AlarmMetricTypeNumeric, Scope: model.AlarmMetricScopeNode},
	{Metric: "pcap_retention", TitleKey: "metricsPcapRetention", Keys: []string{metricKeyPcapRetention}, LabelKeys: []string{"metricsRetentionDays"}, Type: model.AlarmMetricTypeNumeric, Units: "days", Scope: model.AlarmMetricScopeNode},
	{Metric: "eps", TitleKey: "eps", Keys: []string{metricKeyConsumptionEps}, LabelKeys: []string{"metricsConsumptionEps"}, Type: model.AlarmMetricTypeNumeric, Scope: model.AlarmMetricScopeNode},
	{Metric: "loss", TitleKey: "metricsLoss", Keys: []string{metricKeySuricataLoss, metricKeyZeekLoss}, LabelKeys: []string{"suricataLoss", "zeekLoss"}, Type: model.AlarmMetricTypeNumeric, Units: "percent", Scope: model.AlarmMetricScopeNode},
	{Metric: "capture_loss", TitleKey: "metricsCaptureLoss", Keys: []string{metricKeyZeekCaptureLoss}, LabelKeys: []string{"metricsLoss"}, Type: model.AlarmMetricTypeNumeric, Units: "percent", Scope: model.AlarmMetricScopeNode},
	{Metric: "net", TitleKey: "metricsNetTraffic", Keys: []string{metricKeyTrafficManIn, metricKeyTrafficManOut, metricKeyTrafficMonIn}, LabelKeys: []string{"metricsTrafficManIn", "metricsTrafficManOut", "metricsTrafficMonIn"}, Type: model.AlarmMetricTypeNumeric, Units: "mbs", Scope: model.AlarmMetricScopeNode},
	{Metric: "net_drops", TitleKey: "metricsMonitorDrops", Keys: []string{metricKeyTrafficMonDrops}, LabelKeys: []string{"metricsDrops"}, Type: model.AlarmMetricTypeNumeric, Units: "pps", Scope: model.AlarmMetricScopeNode},
	{Metric: "container_cpu", TitleKey: "metricsContainerCpu", Keys: []string{"container_cpu"}, LabelKeys: []string{"metricsCpuPct"}, Type: model.AlarmMetricTypeNumeric, Units: "percent", Scope: model.AlarmMetricScopeContainer},
	{Metric: "container_mem", TitleKey: "metricsContainerMem", Keys: []string{"container_mem"}, LabelKeys: []string{"metricsMemPct"}, Type: model.AlarmMetricTypeNumeric, Units: "percent", Scope: model.AlarmMetricScopeContainer},
	{Metric: "container_net_in", TitleKey: "metricsContainerNetIn", Keys: []string{"container_net_in"}, LabelKeys: []string{"metricsTrafficMonIn"}, Type: model.AlarmMetricTypeNumeric, Units: "bits", Scope: model.AlarmMetricScopeContainer},
	{Metric: "container_uptime", TitleKey: "metricsContainerUptime", Keys: []string{"container_uptime"}, LabelKeys: []string{"metricsUptime"}, Type: model.AlarmMetricTypeNumeric, Units: "seconds", Scope: model.AlarmMetricScopeContainer},
	{Metric: "node_status", TitleKey: "nodeStatus", Keys: []string{"status"}, LabelKeys: []string{"status"}, Type: model.AlarmMetricTypeString, Scope: model.AlarmMetricScopeNode},
	{Metric: "connection_status", TitleKey: "nodeStatusConnection", Keys: []string{"connectionStatus"}, LabelKeys: []string{"connectionStatus"}, Type: model.AlarmMetricTypeString, Scope: model.AlarmMetricScopeNode},
	{Metric: "raid_status", TitleKey: "nodeStatusRaid", Keys: []string{metricKeyRaidStatus}, LabelKeys: []string{"raidStatus"}, Type: model.AlarmMetricTypeString, Scope: model.AlarmMetricScopeNode},
	{Metric: "process_status", TitleKey: "nodeStatusProcess", Keys: []string{"processStatus"}, LabelKeys: []string{"processStatus"}, Type: model.AlarmMetricTypeString, Scope: model.AlarmMetricScopeNode},
	{Metric: "eventstore_status", TitleKey: "eventstoreStatus", Keys: []string{metricKeyEventstoreStatus}, LabelKeys: []string{"eventstoreStatus"}, Type: model.AlarmMetricTypeString, Scope: model.AlarmMetricScopeNode},
	{Metric: "os_needs_restart", TitleKey: "restartRequired", Keys: []string{metricKeyOsNeedsRestart}, LabelKeys: []string{"restartRequired"}, Type: model.AlarmMetricTypeBool, Scope: model.AlarmMetricScopeNode},
	{Metric: "suri_rules_loaded", TitleKey: "suriRulesLoaded", Keys: []string{metricKeySuriRulesLoaded}, LabelKeys: []string{"suriRulesLoaded"}, Type: model.AlarmMetricTypeNumeric, Scope: model.AlarmMetricScopeNode},
	{Metric: "suri_rules_failed", TitleKey: "suriRulesFailed", Keys: []string{metricKeySuriRulesFailed}, LabelKeys: []string{"suriRulesFailed"}, Type: model.AlarmMetricTypeNumeric, Scope: model.AlarmMetricScopeNode},
	{Metric: "suri_rules_status", TitleKey: "suriRulesStatus", Keys: []string{metricKeySuriRulesStatus}, LabelKeys: []string{"suriRulesStatus"}, Type: model.AlarmMetricTypeString, Scope: model.AlarmMetricScopeNode},
	{Metric: "suri_rules_reload_time", TitleKey: "suriRulesReloadTime", Keys: []string{metricKeySuriRulesReloadTime}, LabelKeys: []string{"suriRulesReloadTime"}, Type: model.AlarmMetricTypeString, Scope: model.AlarmMetricScopeNode},
	{Metric: "highstate_age", TitleKey: "lastHighstate", Keys: []string{metricKeyHighstateAge}, LabelKeys: []string{"lastHighstate"}, Type: model.AlarmMetricTypeNumeric, Units: "seconds", Scope: model.AlarmMetricScopeNode},
	{Metric: "gmd_enabled", TitleKey: "gmd", Keys: []string{"gmdEnabled"}, LabelKeys: []string{"gmd"}, Type: model.AlarmMetricTypeBool, Scope: model.AlarmMetricScopeNode},
	{Metric: "lks_enabled", TitleKey: "lks", Keys: []string{metricKeyLksEnabled}, LabelKeys: []string{"lks"}, Type: model.AlarmMetricTypeBool, Scope: model.AlarmMetricScopeNode},
	{Metric: "fps_enabled", TitleKey: "fps", Keys: []string{metricKeyFpsEnabled}, LabelKeys: []string{"fps"}, Type: model.AlarmMetricTypeBool, Scope: model.AlarmMetricScopeNode},
}

// DefaultAlarmMetrics returns available grid metric metadata for alarm configurations.
func DefaultAlarmMetrics() []model.AlarmMetricInfo {
	res := make([]model.AlarmMetricInfo, len(defaultAlarmMetrics))
	copy(res, defaultAlarmMetrics)
	return res
}

// GetAlarmMetricInfo returns the AlarmMetricInfo for a given metric name.
func GetAlarmMetricInfo(metric string) (*model.AlarmMetricInfo, bool) {
	name := strings.ToLower(strings.TrimSpace(metric))
	for i := range defaultAlarmMetrics {
		if strings.ToLower(defaultAlarmMetrics[i].Metric) == name {
			return &defaultAlarmMetrics[i], true
		}
	}
	return nil, false
}

// IsContainerMetric returns true if the metric targets container-level metrics across a node.
func IsContainerMetric(metric string) bool {
	if info, found := GetAlarmMetricInfo(metric); found {
		return info.Scope == model.AlarmMetricScopeContainer
	}
	return false
}

// ValidateAlarmThreshold checks that the threshold is valid for the given metric type.
func ValidateAlarmThreshold(metric, threshold string) error {
	trimmed := strings.TrimSpace(threshold)
	if trimmed == "" {
		return errors.New("alarm threshold is required")
	}
	if len(trimmed) > model.MAX_ALARM_THRESHOLD_LEN {
		return errors.New("alarm threshold exceeds maximum allowed length")
	}

	info, found := GetAlarmMetricInfo(metric)
	if !found {
		return nil
	}

	switch info.Type {
	case model.AlarmMetricTypeBool:
		if trimmed != "true" && trimmed != "false" && trimmed != "1" && trimmed != "0" {
			return errors.New("alarm threshold must be a boolean value (true/false)")
		}
	case model.AlarmMetricTypeString:
		return nil
	default:
		if _, err := strconv.ParseFloat(trimmed, 64); err != nil {
			return errors.New("alarm threshold must be a valid number")
		}
	}
	return nil
}

// LookupAlarmMetric returns the catalog metric spelled exactly as metric, as the evaluator
// matches it. A non-empty key must also be one of its keys, spelled exactly.
func LookupAlarmMetric(metric, key string) (*model.AlarmMetricInfo, bool) {
	for i := range defaultAlarmMetrics {
		info := &defaultAlarmMetrics[i]
		if info.Metric == metric && (key == "" || slices.Contains(info.Keys, key)) {
			return info, true
		}
	}
	return nil, false
}

// AlarmOperatorsFor returns the operators the Grid page offers for a metric type.
func AlarmOperatorsFor(metricType string) []string {
	switch metricType {
	case model.AlarmMetricTypeString:
		return []string{model.AlarmOperatorEQ, model.AlarmOperatorNEQ, model.AlarmOperatorContains}
	case model.AlarmMetricTypeBool:
		return []string{model.AlarmOperatorEQ, model.AlarmOperatorNEQ}
	default:
		return []string{model.AlarmOperatorGT, model.AlarmOperatorGTE, model.AlarmOperatorLT, model.AlarmOperatorLTE, model.AlarmOperatorEQ, model.AlarmOperatorNEQ}
	}
}

// ValidateAlarmOperator checks that the operator is valid for the given metric type.
func ValidateAlarmOperator(metric, operator string) error {
	info, found := GetAlarmMetricInfo(metric)
	if !found || info.Type != model.AlarmMetricTypeBool {
		return nil
	}
	if slices.Contains(AlarmOperatorsFor(info.Type), model.NormalizeOperator(operator)) {
		return nil
	}
	return errors.New("alarm operator must be equals or not equals for a boolean metric")
}

// NormalizeAlarmThreshold returns the canonical form of a threshold for the given metric,
// storing a boolean threshold of 1 or 0 as true or false.
func NormalizeAlarmThreshold(metric, threshold string) string {
	info, found := GetAlarmMetricInfo(metric)
	if !found || info.Type != model.AlarmMetricTypeBool {
		return threshold
	}
	trimmed := strings.TrimSpace(threshold)
	switch trimmed {
	case "1":
		return "true"
	case "0":
		return "false"
	}
	return trimmed
}

// PrepareAlarm normalizes and validates an alarm before it is saved.
func PrepareAlarm(alarm *model.Alarm) error {
	alarm.Operator = model.NormalizeOperator(alarm.Operator)
	if err := model.ValidateAlarm(alarm); err != nil {
		return err
	}
	if err := ValidateAlarmThreshold(alarm.Metric, alarm.Threshold); err != nil {
		return err
	}
	if err := ValidateAlarmOperator(alarm.Metric, alarm.Operator); err != nil {
		return err
	}
	alarm.Threshold = NormalizeAlarmThreshold(alarm.Metric, alarm.Threshold)
	return nil
}

// parseBoolThreshold reads a boolean threshold. strconv.ParseBool is not used because
// it accepts spellings such as t and f that threshold validation rejects.
func parseBoolThreshold(threshold string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(threshold)) {
	case "true", "1":
		return true, true
	case "false", "0":
		return false, true
	}
	return false, false
}

// ALARM_VALUE_DECIMAL_PLACES is the minimum number of decimal places kept when a
// numeric metric value is rendered for alarm states and notifications.
const ALARM_VALUE_DECIMAL_PLACES = 2

// FormatMetricValue renders a metric value for display in alarm states and
// notifications. Floats are rounded to one more decimal place than the threshold
// has, or ALARM_VALUE_DECIMAL_PLACES if that is greater, with trailing zeros removed.
// A value that differs from the threshold gains places until it no longer renders
// equal to it. All other values use their default formatting.
func FormatMetricValue(val any, threshold string) string {
	var f float64
	switch typed := val.(type) {
	case float64:
		f = typed
	case float32:
		f = float64(typed)
	default:
		return fmt.Sprintf("%v", val)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Sprintf("%v", f)
	}
	places := ALARM_VALUE_DECIMAL_PLACES
	if t, err := strconv.ParseFloat(strings.TrimSpace(threshold), 64); err == nil {
		// Expand the parsed threshold so exponent forms such as 1e-3 count their places.
		expanded := strconv.FormatFloat(t, 'f', -1, 64)
		if dot := strings.IndexByte(expanded, '.'); dot >= 0 {
			places = max(places, len(expanded)-dot)
		}
		for f != t && formatFloat(f, places) == formatFloat(t, places) {
			places++
		}
	}
	return formatFloat(f, places)
}

// formatFloat renders a float with the given decimal places, without trailing zeros.
func formatFloat(f float64, places int) string {
	formatted := strings.TrimRight(strings.TrimRight(strconv.FormatFloat(f, 'f', places, 64), "0"), ".")
	if formatted == "-0" {
		return "0"
	}
	return formatted
}

// EvaluateCondition evaluates whether an actual metric value breaches the configured threshold.
func EvaluateCondition(op string, thresholdStr string, actualVal any) bool {
	normOp := model.NormalizeOperator(op)

	if actualBool, isBool := actualVal.(bool); isBool {
		if thresholdBool, ok := parseBoolThreshold(thresholdStr); ok {
			switch normOp {
			case model.AlarmOperatorEQ:
				return actualBool == thresholdBool
			case model.AlarmOperatorNEQ:
				return actualBool != thresholdBool
			}
		}
	}

	actualStr := fmt.Sprintf("%v", actualVal)

	// Try numeric comparison first
	thresholdNum, errThresh := strconv.ParseFloat(strings.TrimSpace(thresholdStr), 64)
	actualNum, errActual := strconv.ParseFloat(strings.TrimSpace(actualStr), 64)

	if errThresh == nil && errActual == nil {
		switch normOp {
		case model.AlarmOperatorGT:
			return actualNum > thresholdNum
		case model.AlarmOperatorGTE:
			return actualNum >= thresholdNum
		case model.AlarmOperatorLT:
			return actualNum < thresholdNum
		case model.AlarmOperatorLTE:
			return actualNum <= thresholdNum
		case model.AlarmOperatorEQ:
			return math.Abs(actualNum-thresholdNum) < 1e-9
		case model.AlarmOperatorNEQ:
			return math.Abs(actualNum-thresholdNum) >= 1e-9
		}
	}

	// String / Boolean comparisons
	tLower := strings.ToLower(strings.TrimSpace(thresholdStr))
	aLower := strings.ToLower(strings.TrimSpace(actualStr))

	switch normOp {
	case model.AlarmOperatorEQ:
		return aLower == tLower
	case model.AlarmOperatorNEQ:
		return aLower != tLower
	case model.AlarmOperatorContains:
		return strings.Contains(aLower, tLower)
	case model.AlarmOperatorGT:
		return actualStr > thresholdStr
	case model.AlarmOperatorGTE:
		return actualStr >= thresholdStr
	case model.AlarmOperatorLT:
		return actualStr < thresholdStr
	case model.AlarmOperatorLTE:
		return actualStr <= thresholdStr
	default:
		return false
	}
}

// ExtractMetricValue extracts the metric value from a Node model struct, along with the
// key UpdateNodeMetrics records when it copies that value from Telegraf data. The key is
// empty for values that are always evaluated.
func ExtractMetricValue(node *model.Node, metric, key string) (any, bool, string) {
	if node == nil {
		return nil, false, ""
	}
	switch metric {
	case "cpu":
		return node.CpuUsedPct, true, metricKeyCpuUsed
	case "memory":
		return node.MemoryUsedPct, true, metricKeyMemoryUsed
	case "load":
		switch key {
		case metricKeyLoad5:
			return node.Load5m, true, metricKeyLoad5
		case metricKeyLoad15:
			return node.Load15m, true, metricKeyLoad15
		default:
			return node.Load1m, true, metricKeyLoad1
		}
	case "swap":
		return node.SwapUsedPct, true, metricKeySwapUsed
	case "io_wait":
		return node.IoWaitPct, true, metricKeyIoWait
	case "disk":
		if key == metricKeyDiskUsedNsm {
			return node.DiskUsedNsmPct, true, metricKeyDiskUsedNsm
		}
		return node.DiskUsedRootPct, true, metricKeyDiskUsedRoot
	case "system_uptime":
		return float64(node.OsUptimeSeconds), true, metricKeySystemUptime
	case "elasticsearch_size":
		return node.DiskUsedElasticGB, true, metricKeyElasticsearchSize
	case "influxdb_size":
		return node.DiskUsedInfluxDbGB, true, metricKeyInfluxdbSize
	case "redis_queue":
		return float64(node.RedisQueueSize), true, metricKeyRedisQueue
	case "pcap_retention":
		return node.PcapDays, true, metricKeyPcapRetention
	case "eps":
		if key != "" && key != metricKeyConsumptionEps {
			return nil, false, ""
		}
		return float64(node.ConsumptionEps), true, metricKeyConsumptionEps
	case "loss":
		if key == metricKeyZeekLoss {
			return node.ZeekLossPct, true, metricKeyZeekLoss
		}
		return node.SuriLossPct, true, metricKeySuricataLoss
	case "capture_loss":
		return node.CaptureLossPct, true, metricKeyZeekCaptureLoss
	case "net":
		switch key {
		case metricKeyTrafficManIn:
			return node.TrafficManInMbs, true, metricKeyTrafficManIn
		case metricKeyTrafficManOut:
			return node.TrafficManOutMbs, true, metricKeyTrafficManOut
		default:
			return node.TrafficMonInMbs, true, metricKeyTrafficMonIn
		}
	case "net_drops":
		return node.TrafficMonInDropsPps, true, metricKeyTrafficMonDrops
	case "node_status":
		return node.Status, true, ""
	case "connection_status":
		return node.ConnectionStatus, true, ""
	case "raid_status":
		return node.RaidStatus, true, metricKeyRaidStatus
	case "process_status":
		return node.ProcessStatus, true, ""
	case "eventstore_status":
		return node.EventstoreStatus, true, metricKeyEventstoreStatus
	case "os_needs_restart":
		return node.OsNeedsRestart == 1, true, metricKeyOsNeedsRestart
	case "suri_rules_loaded":
		return float64(node.SuriRulesLoaded), true, metricKeySuriRulesLoaded
	case "suri_rules_failed":
		return float64(node.SuriRulesFailed), true, metricKeySuriRulesFailed
	case "suri_rules_status":
		return node.SuriRulesStatus, true, metricKeySuriRulesStatus
	case "suri_rules_reload_time":
		return node.SuriRulesReloadTime, true, metricKeySuriRulesReloadTime
	case "highstate_age":
		return float64(node.HighstateAgeSeconds), true, metricKeyHighstateAge
	case "gmd_enabled":
		return node.GmdEnabled == 1, true, ""
	case "lks_enabled":
		return node.LksEnabled == 1, true, metricKeyLksEnabled
	case "fps_enabled":
		return node.FpsEnabled == 1, true, metricKeyFpsEnabled
	default:
		return nil, false, ""
	}
}

// epsSuppressed reports whether an EPS alarm must not breach on a node because Elastic Agents
// don't send events to managers while manager ingest is off.
func epsSuppressed(metric string, node *model.Node, pm *PostgresMetrics) bool {
	return metric == "eps" && pm != nil && !pm.ManagerIngestEnabled() && node.IsPureManager()
}
