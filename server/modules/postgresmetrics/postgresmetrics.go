// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package postgresmetrics

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/apex/log"
	"github.com/security-onion-solutions/securityonion-soc/licensing"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/server/modules/postgresmetrics/database"
)

type PostgresMetrics struct {
	server               *server.Server
	dbStore              *database.Store
	cacheLock            sync.Mutex
	cacheExpirationMs    int
	maxMetricAgeSeconds  int
	managerIngestEnabled bool

	lastUpdate time.Time

	reported map[string]map[string]bool

	// Cached node-specific statuses/metrics
	raidStatus           map[string]int
	processStatus        map[string]int
	processJson          map[string]string
	consumptionEps       map[string]int
	searchConsumptionEps map[string]int
	eventstoreStatus     map[string]string
	osNeedsRestart       map[string]int
	osUptime             map[string]int
	diskTotalRootGB      map[string]float64
	diskUsedRootPct      map[string]float64
	diskTotalNsmGB       map[string]float64
	diskUsedNsmPct       map[string]float64
	cpuIdlePct           map[string]float64
	memoryTotalGB        map[string]float64
	memoryUsedPct        map[string]float64
	swapTotalGB          map[string]float64
	swapUsedPct          map[string]float64
	pcapDays             map[string]float64
	suriLossPct          map[string]float64
	suriRulesLoaded      map[string]int
	suriRulesFailed      map[string]int
	suriRulesReloadTime  map[string]string
	suriRulesStatus      map[string]string
	zeekLossPct          map[string]float64
	captureLossPct       map[string]float64
	trafficMonInMbs      map[string]float64
	trafficMonInDropsPps map[string]float64
	trafficManInMbs      map[string]float64
	trafficManOutMbs     map[string]float64
	redisQueueSize       map[string]int
	ioWaitPct            map[string]float64
	load1m               map[string]float64
	load5m               map[string]float64
	load15m              map[string]float64
	diskUsedElasticGB    map[string]float64
	diskUsedInfluxDbGB   map[string]float64
	highstateAgeSeconds  map[string]int
	fpsEnabled           map[string]int
	lksEnabled           map[string]int
}

func NewPostgresMetrics(srv *server.Server) *PostgresMetrics {
	var store *database.Store
	if srv != nil && srv.DB != nil {
		store = database.New(srv.DB)
	}
	return &PostgresMetrics{
		server:               srv,
		dbStore:              store,
		managerIngestEnabled: true,
		reported:             make(map[string]map[string]bool),
		raidStatus:           make(map[string]int),
		processStatus:        make(map[string]int),
		processJson:          make(map[string]string),
		consumptionEps:       make(map[string]int),
		searchConsumptionEps: make(map[string]int),
		eventstoreStatus:     make(map[string]string),
		osNeedsRestart:       make(map[string]int),
		osUptime:             make(map[string]int),
		diskTotalRootGB:      make(map[string]float64),
		diskUsedRootPct:      make(map[string]float64),
		diskTotalNsmGB:       make(map[string]float64),
		diskUsedNsmPct:       make(map[string]float64),
		cpuIdlePct:           make(map[string]float64),
		memoryTotalGB:        make(map[string]float64),
		memoryUsedPct:        make(map[string]float64),
		swapTotalGB:          make(map[string]float64),
		swapUsedPct:          make(map[string]float64),
		pcapDays:             make(map[string]float64),
		suriLossPct:          make(map[string]float64),
		suriRulesLoaded:      make(map[string]int),
		suriRulesFailed:      make(map[string]int),
		suriRulesReloadTime:  make(map[string]string),
		suriRulesStatus:      make(map[string]string),
		zeekLossPct:          make(map[string]float64),
		captureLossPct:       make(map[string]float64),
		trafficMonInMbs:      make(map[string]float64),
		trafficMonInDropsPps: make(map[string]float64),
		trafficManInMbs:      make(map[string]float64),
		trafficManOutMbs:     make(map[string]float64),
		redisQueueSize:       make(map[string]int),
		ioWaitPct:            make(map[string]float64),
		load1m:               make(map[string]float64),
		load5m:               make(map[string]float64),
		load15m:              make(map[string]float64),
		diskUsedElasticGB:    make(map[string]float64),
		diskUsedInfluxDbGB:   make(map[string]float64),
		highstateAgeSeconds:  make(map[string]int),
		fpsEnabled:           make(map[string]int),
		lksEnabled:           make(map[string]int),
	}
}

func (pm *PostgresMetrics) Init(cacheExpirationMs, maxMetricAgeSeconds int, managerIngestEnabled bool) {
	pm.cacheExpirationMs = cacheExpirationMs
	pm.maxMetricAgeSeconds = maxMetricAgeSeconds
	pm.managerIngestEnabled = managerIngestEnabled
	if pm.dbStore == nil && pm.server != nil && pm.server.DB != nil {
		pm.dbStore = database.New(pm.server.DB)
	}
}

func (pm *PostgresMetrics) SetStore(store *database.Store) {
	pm.dbStore = store
}

func (pm *PostgresMetrics) GetMaxMetricAgeSeconds() int {
	return pm.maxMetricAgeSeconds
}

func (pm *PostgresMetrics) ManagerIngestEnabled() bool {
	return pm.managerIngestEnabled
}

func (pm *PostgresMetrics) GetGridEps(ctx context.Context) int {
	pm.updateCache(ctx)
	pm.cacheLock.Lock()
	defer pm.cacheLock.Unlock()

	eps := 0
	for _, hostEps := range pm.searchConsumptionEps {
		eps += hostEps
	}
	return eps
}

func (pm *PostgresMetrics) UpdateNodeMetrics(ctx context.Context, node *model.Node) bool {
	pm.updateCache(ctx)
	pm.cacheLock.Lock()
	defer pm.cacheLock.Unlock()

	host := node.Id

	node.RaidStatus = pm.getRaidStatus(host)
	node.ProcessStatus = pm.getProcessStatus(host)
	node.ProcessJson = pm.getProcessJson(host)
	node.EventstoreStatus = pm.getEventstoreStatus(host)
	if _, exists := pm.raidStatus[host]; exists {
		pm.recordReported(host, metricKeyRaidStatus)
	}
	if _, exists := pm.eventstoreStatus[host]; exists {
		pm.recordReported(host, metricKeyEventstoreStatus)
	}

	copyCachedValue(pm, pm.osNeedsRestart, host, &node.OsNeedsRestart, metricKeyOsNeedsRestart)
	copyCachedValue(pm, pm.osUptime, host, &node.OsUptimeSeconds, metricKeySystemUptime)

	copyCachedValue(pm, pm.diskTotalRootGB, host, &node.DiskTotalRootGB, "")
	copyCachedValue(pm, pm.diskUsedRootPct, host, &node.DiskUsedRootPct, metricKeyDiskUsedRoot)
	copyCachedValue(pm, pm.diskTotalNsmGB, host, &node.DiskTotalNsmGB, "")
	copyCachedValue(pm, pm.diskUsedNsmPct, host, &node.DiskUsedNsmPct, metricKeyDiskUsedNsm)

	node.CpuUsedPct = 0
	if val, exists := pm.cpuIdlePct[host]; exists {
		node.CpuUsedPct = 100.0 - val
		pm.recordReported(host, metricKeyCpuUsed)
	}
	copyCachedValue(pm, pm.memoryTotalGB, host, &node.MemoryTotalGB, "")
	copyCachedValue(pm, pm.memoryUsedPct, host, &node.MemoryUsedPct, metricKeyMemoryUsed)
	copyCachedValue(pm, pm.swapTotalGB, host, &node.SwapTotalGB, "")
	copyCachedValue(pm, pm.swapUsedPct, host, &node.SwapUsedPct, metricKeySwapUsed)

	copyCachedValue(pm, pm.pcapDays, host, &node.PcapDays, metricKeyPcapRetention)
	copyCachedValue(pm, pm.suriLossPct, host, &node.SuriLossPct, metricKeySuricataLoss)
	copyCachedValue(pm, pm.zeekLossPct, host, &node.ZeekLossPct, metricKeyZeekLoss)
	copyCachedValue(pm, pm.captureLossPct, host, &node.CaptureLossPct, metricKeyZeekCaptureLoss)

	copyCachedValue(pm, pm.suriRulesLoaded, host, &node.SuriRulesLoaded, metricKeySuriRulesLoaded)
	copyCachedValue(pm, pm.suriRulesFailed, host, &node.SuriRulesFailed, metricKeySuriRulesFailed)
	copyCachedValue(pm, pm.suriRulesReloadTime, host, &node.SuriRulesReloadTime, metricKeySuriRulesReloadTime)
	copyCachedValue(pm, pm.suriRulesStatus, host, &node.SuriRulesStatus, metricKeySuriRulesStatus)

	copyCachedValue(pm, pm.consumptionEps, host, &node.ConsumptionEps, metricKeyConsumptionEps)
	copyCachedValue(pm, pm.redisQueueSize, host, &node.RedisQueueSize, metricKeyRedisQueue)
	copyCachedValue(pm, pm.diskUsedElasticGB, host, &node.DiskUsedElasticGB, metricKeyElasticsearchSize)
	copyCachedValue(pm, pm.diskUsedInfluxDbGB, host, &node.DiskUsedInfluxDbGB, metricKeyInfluxdbSize)
	copyCachedValue(pm, pm.highstateAgeSeconds, host, &node.HighstateAgeSeconds, metricKeyHighstateAge)

	copyCachedValue(pm, pm.fpsEnabled, host, &node.FpsEnabled, metricKeyFpsEnabled)
	copyCachedValue(pm, pm.lksEnabled, host, &node.LksEnabled, metricKeyLksEnabled)

	// fetch_network_rates.go records 0 monitor traffic for hosts without a monitor interface,
	// so presence in these maps doesn't mean the node reports monitor traffic.
	if copyCachedValue(pm, pm.trafficMonInMbs, host, &node.TrafficMonInMbs, "") && node.HasMonitorInterface() {
		pm.recordReported(host, metricKeyTrafficMonIn)
	}
	if copyCachedValue(pm, pm.trafficMonInDropsPps, host, &node.TrafficMonInDropsPps, "") && node.HasMonitorInterface() {
		pm.recordReported(host, metricKeyTrafficMonDrops)
	}
	copyCachedValue(pm, pm.trafficManInMbs, host, &node.TrafficManInMbs, metricKeyTrafficManIn)
	copyCachedValue(pm, pm.trafficManOutMbs, host, &node.TrafficManOutMbs, metricKeyTrafficManOut)

	copyCachedValue(pm, pm.load1m, host, &node.Load1m, metricKeyLoad1)
	copyCachedValue(pm, pm.load5m, host, &node.Load5m, metricKeyLoad5)
	copyCachedValue(pm, pm.load15m, host, &node.Load15m, metricKeyLoad15)
	copyCachedValue(pm, pm.ioWaitPct, host, &node.IoWaitPct, metricKeyIoWait)

	licensing.ValidateFeature(licensing.FEAT_FPS, node.FpsEnabled == 1)
	licensing.ValidateFeature(licensing.FEAT_GMD, node.IsProcessRunning("so-kafka"))
	licensing.ValidateFeature(licensing.FEAT_LKS, node.LksEnabled == 1)

	node.HistoricalMetricsEnabled = true
	enhancedStatusEnabled := (pm.server.DB != nil)
	status := node.UpdateOverallStatus(enhancedStatusEnabled)

	return status
}

// copyCachedValue sets dst to the host's cached value, or to the zero value when the host has
// no recent row, so a metric that stops arriving reads 0. It records reportedKey, when not
// empty, only for a host present in values, and returns whether it was present. It must be
// called with cacheLock held.
func copyCachedValue[T any](pm *PostgresMetrics, values map[string]T, host string, dst *T, reportedKey string) bool {
	val, exists := values[host]
	*dst = val
	if exists && reportedKey != "" {
		pm.recordReported(host, reportedKey)
	}
	return exists
}

// recordReported must be called with cacheLock held.
func (pm *PostgresMetrics) recordReported(host, key string) {
	keys, exists := pm.reported[host]
	if !exists {
		keys = make(map[string]bool)
		pm.reported[host] = keys
	}
	keys[key] = true
}

// HasReported returns true once UpdateNodeMetrics has copied the value for the metric key
// onto the host's node from Telegraf data since SOC started.
func (pm *PostgresMetrics) HasReported(host, key string) bool {
	pm.cacheLock.Lock()
	defer pm.cacheLock.Unlock()
	return pm.reported[host][key]
}

func (pm *PostgresMetrics) updateCache(ctx context.Context) {
	pm.cacheLock.Lock()
	defer pm.cacheLock.Unlock()

	now := time.Now()
	if now.Sub(pm.lastUpdate).Milliseconds() < int64(pm.cacheExpirationMs) {
		return
	}

	if pm.server.DB == nil {
		log.Warn("Postgres metrics: database connection not available")
		return
	}

	if pm.dbStore == nil {
		pm.dbStore = database.New(pm.server.DB)
	}

	startTime := now.Add(-time.Duration(pm.maxMetricAgeSeconds) * time.Second)

	// CPU usage
	refreshCache(&pm.cpuIdlePct)(pm.dbStore.FetchFloatValues(ctx, "cpu", "usage_idle", "cpu", "cpu-total", startTime))
	refreshCache(&pm.ioWaitPct)(pm.dbStore.FetchFloatValues(ctx, "cpu", "usage_iowait", "cpu", "cpu-total", startTime))

	// Memory & Swap
	refreshCache(&pm.memoryTotalGB)(pm.dbStore.FetchFloatValues(ctx, "mem", "total", "", "", startTime, 1.0/(1000.0*1000.0*1000.0)))
	refreshCache(&pm.memoryUsedPct)(pm.dbStore.FetchFloatValues(ctx, "mem", "used_percent", "", "", startTime))
	refreshCache(&pm.swapTotalGB)(pm.dbStore.FetchFloatValues(ctx, "swap", "total", "", "", startTime, 1.0/(1000.0*1000.0*1000.0)))
	refreshCache(&pm.swapUsedPct)(pm.dbStore.FetchFloatValues(ctx, "swap", "used_percent", "", "", startTime))

	// Load and uptime
	refreshCache(&pm.load1m)(pm.dbStore.FetchFloatValues(ctx, "system", "load1", "", "", startTime))
	refreshCache(&pm.load5m)(pm.dbStore.FetchFloatValues(ctx, "system", "load5", "", "", startTime))
	refreshCache(&pm.load15m)(pm.dbStore.FetchFloatValues(ctx, "system", "load15", "", "", startTime))
	refreshCache(&pm.osUptime)(pm.dbStore.FetchIntValues(ctx, "system", "uptime", "", "", startTime))

	// Disk / and /nsm
	refreshCache(&pm.diskTotalRootGB)(pm.dbStore.FetchFloatValues(ctx, "disk", "total", "path", "/", startTime, 1.0/(1000.0*1000.0*1000.0)))
	refreshCache(&pm.diskUsedRootPct)(pm.dbStore.FetchFloatValues(ctx, "disk", "used_percent", "path", "/", startTime))
	refreshCache(&pm.diskTotalNsmGB)(pm.dbStore.FetchFloatValues(ctx, "disk", "total", "path", "/nsm", startTime, 1.0/(1000.0*1000.0*1000.0)))
	refreshCache(&pm.diskUsedNsmPct)(pm.dbStore.FetchFloatValues(ctx, "disk", "used_percent", "path", "/nsm", startTime))

	// RAID, Process, EPS
	refreshCache(&pm.raidStatus)(pm.dbStore.FetchIntValues(ctx, "raid", "nsmraid", "", "", startTime))
	refreshCache(&pm.processStatus)(pm.dbStore.FetchIntValues(ctx, "sostatus", "status", "", "", startTime))
	refreshCache(&pm.processJson)(pm.dbStore.FetchStringValues(ctx, "sostatus", "json", "", "", startTime))
	refreshCache(&pm.consumptionEps)(pm.dbStore.FetchIntValues(ctx, "consumptioneps", "eps", "", "", startTime))
	refreshCache(&pm.searchConsumptionEps)(pm.dbStore.FetchIntValues(ctx, "consumptioneps", "eps", "stage", "search", startTime))

	// Elasticsearch
	refreshCache(&pm.eventstoreStatus)(pm.dbStore.FetchStringValues(ctx, "elasticsearch_cluster_health", "status", "", "", startTime))

	// Pcap age, Suricata rules, drops, Zeek loss
	refreshCache(&pm.pcapDays)(pm.dbStore.FetchFloatValues(ctx, "pcapage", "seconds", "", "", startTime, 1.0/(24.0*60.0*60.0)))
	refreshCache(&pm.suriLossPct)(pm.dbStore.FetchFloatValues(ctx, "suridrop", "drop", "", "", startTime, 100.0))
	refreshCache(&pm.zeekLossPct)(pm.dbStore.FetchFloatValues(ctx, "zeekdrop", "drop", "", "", startTime, 100.0))
	refreshCache(&pm.captureLossPct)(pm.dbStore.FetchFloatValues(ctx, "zeekcaptureloss", "loss", "", "", startTime))

	refreshCache(&pm.suriRulesLoaded)(pm.dbStore.FetchIntValues(ctx, "surirules", "loaded", "", "", startTime))
	refreshCache(&pm.suriRulesFailed)(pm.dbStore.FetchIntValues(ctx, "surirules", "failed", "", "", startTime))
	refreshCache(&pm.suriRulesReloadTime)(pm.dbStore.FetchStringValues(ctx, "surirules", "reload_time", "", "", startTime))
	refreshCache(&pm.suriRulesStatus)(pm.dbStore.FetchStringValues(ctx, "surirules", "status", "", "", startTime))

	refreshCache(&pm.redisQueueSize)(pm.dbStore.FetchIntValues(ctx, "redisqueue", "unparsed", "", "", startTime))
	refreshCache(&pm.diskUsedElasticGB)(pm.dbStore.FetchFloatValues(ctx, "elasticsearch_indices", "store_size_in_bytes", "", "", startTime, 1.0/(1000.0*1000.0*1000.0)))
	refreshCache(&pm.diskUsedInfluxDbGB)(pm.dbStore.FetchFloatValues(ctx, "influxsize", "kbytes", "", "", startTime, 1.0/(1000.0*1000.0)))
	refreshCache(&pm.highstateAgeSeconds)(pm.dbStore.FetchIntValues(ctx, "salt", "highstate_age_seconds", "", "", startTime))

	refreshCache(&pm.osNeedsRestart)(pm.dbStore.FetchIntValues(ctx, "os", "restart", "", "", startTime))
	refreshCache(&pm.fpsEnabled)(pm.dbStore.FetchIntValues(ctx, "features", "fps", "", "", startTime))
	refreshCache(&pm.lksEnabled)(pm.dbStore.FetchIntValues(ctx, "features", "lks", "", "", startTime))

	if rates, err := pm.dbStore.FetchNetworkRates(ctx, startTime); err == nil {
		pm.trafficMonInMbs = rates.TrafficMonInMbs
		pm.trafficMonInDropsPps = rates.TrafficMonInDropsPps
		pm.trafficManInMbs = rates.TrafficManInMbs
		pm.trafficManOutMbs = rates.TrafficManOutMbs
	}

	pm.lastUpdate = now
}

// refreshCache returns a setter that replaces the cached map only when its query succeeded, so a
// failed query keeps the previous values rather than zeroing every node.
func refreshCache[T any](cache *map[string]T) func(map[string]T, error) {
	return func(values map[string]T, err error) {
		if err == nil {
			*cache = values
		}
	}
}

func (pm *PostgresMetrics) getRaidStatus(host string) string {
	status := model.NodeStatusUnknown
	if val, exists := pm.raidStatus[host]; exists {
		switch val {
		case 0:
			status = model.NodeStatusOk
		case 1:
			status = model.NodeStatusFault
		}
	}
	return status
}

func (pm *PostgresMetrics) getProcessStatus(host string) string {
	status := model.NodeStatusUnknown
	if val, exists := pm.processStatus[host]; exists {
		switch val {
		case 0:
			status = model.NodeStatusOk
		case 1:
			status = model.NodeStatusFault
		}
	}
	return status
}

func (pm *PostgresMetrics) getProcessJson(host string) string {
	return pm.processJson[host]
}

func (pm *PostgresMetrics) getEventstoreStatus(host string) string {
	status := model.NodeStatusUnknown
	if val, exists := pm.eventstoreStatus[host]; exists {
		switch val {
		case "green":
			status = model.NodeStatusOk
		case "red":
			status = model.NodeStatusFault
		case "yellow":
			status = model.NodeStatusPending
		}
	}
	return status
}

func (pm *PostgresMetrics) GetTimeSeriesMetrics(ctx context.Context, nodeId, container string, metricType string, startTime, endTime time.Time) (map[string][]model.MetricSample, error) {
	if err := pm.server.CheckAuthorized(ctx, "read", "nodes"); err != nil {
		return nil, err
	}
	if pm.server.DB == nil {
		return nil, errors.New("database not available")
	}

	if pm.dbStore == nil {
		pm.dbStore = database.New(pm.server.DB)
	}

	return pm.dbStore.GetTimeSeriesMetrics(ctx, nodeId, container, metricType, startTime, endTime)
}
