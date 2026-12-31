// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package model

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNodeTrafficMonInDropsPpsJSON(t *testing.T) {
	node := NewNode("id1")
	node.TrafficMonInDropsPps = 5
	data, err := json.Marshal(node)
	assert.NoError(t, err)
	assert.Contains(t, string(data), `"trafficMonInDropsPps":5`)
	assert.NotContains(t, string(data), "trafficMonInDropsMbs")

	decoded := NewNode("id1")
	assert.NoError(t, json.Unmarshal([]byte(`{"trafficMonInDropsPps":7.5}`), decoded))
	assert.Equal(t, 7.5, decoded.TrafficMonInDropsPps)

	legacy := NewNode("id1")
	assert.NoError(t, json.Unmarshal([]byte(`{"trafficMonInDropsMbs":7.5}`), legacy))
	assert.Equal(t, 0.0, legacy.TrafficMonInDropsPps)
}

func testModel(tester *testing.T, newModel string, model string, front string, back string) {
	node := NewNode("")
	node.SetModel(newModel)
	assert.Equal(tester, model, node.Model)
	assert.Equal(tester, front, node.ImageFront)
	assert.Equal(tester, back, node.ImageBack)
}

func TestSetModel(tester *testing.T) {
	testModel(tester, "", "N/A", "", "")
	testModel(tester, "foo", "N/A", "", "")
	testModel(tester, "SOSMN", "SOSMN", "sos-1u-front-thumb.jpg", "sos-1u-ethernet-back-thumb.jpg")
	testModel(tester, "SOS1000", "SOS1000", "sos-1u-front-thumb.jpg", "sos-1u-ethernet-back-thumb.jpg")
	testModel(tester, "SOS500", "SOS500", "sos-1u-front-thumb.jpg", "sos-1u-ethernet-back-thumb.jpg")
	testModel(tester, "SOSSNNV", "SOSSNNV", "sos-1u-front-thumb.jpg", "sos-1u-sfp-back-thumb.jpg")
	testModel(tester, "SOS1000F", "SOS1000F", "sos-1u-front-thumb.jpg", "sos-1u-sfp-back-thumb.jpg")
	testModel(tester, "SOS10K", "SOS10K", "sos-1u-front-thumb.jpg", "sos-1u-sfp-back-thumb.jpg")
	testModel(tester, "SOS4000", "SOS4000", "sos-2u-front-thumb.jpg", "sos-2u-back-thumb.jpg")
	testModel(tester, "SOSSN7200", "SOSSN7200", "sos-2u-front-thumb.jpg", "sos-2u-back-thumb.jpg")
	testModel(tester, "SO2AMI01", "SO2AMI01", "so-cloud-aws.jpg", "")
	testModel(tester, "SO2AZI01", "SO2AZI01", "so-cloud-azure.jpg", "")
	testModel(tester, "SO2GCI01", "SO2GCI01", "so-cloud-gcp.jpg", "")
	testModel(tester, "SOS500-DE02", "SOS500-DE02", "500v2_front_thumb.jpg", "500v2_back_thumb.jpg")
	testModel(tester, "SOSMN-DE02", "SOSMN-DE02", "MNv2_front_thumb.jpg", "MNv2_back_thumb.jpg")
	testModel(tester, "SOS1000-DE02", "SOS1000-DE02", "MNv2_front_thumb.jpg", "MNv2_back_thumb.jpg")
	testModel(tester, "SOS2000-DE02", "SOS2000-DE02", "MNv2_front_thumb.jpg", "MNv2_back_thumb.jpg")
	testModel(tester, "SOS5000-DE02", "SOS5000-DE02", "5000v2_front_thumb.jpg", "5000v2_back_thumb.jpg")
	testModel(tester, "SOSSN7200-DE02", "SOSSN7200-DE02", "5000v2_front_thumb.jpg", "5000v2_back_thumb.jpg")
	testModel(tester, "SOS10K-DE02", "SOS10K-DE02", "NVv2_front_thumb.jpg", "NVv2_back_thumb.jpg")
	testModel(tester, "SOS10KNV-DE02", "SOS10KNV-DE02", "NVv2_front_thumb.jpg", "NVv2_back_thumb.jpg")
	testModel(tester, "SOSSNNV-DE02", "SOSSNNV-DE02", "NVv2_front_thumb.jpg", "NVv2_back_thumb.jpg")
	testModel(tester, "SOS-GOFAST-LT-DE02", "SOS-GOFAST-LT-DE02", "GOFASTv2_front_thumb.jpg", "GOFASTv2_back_thumb.jpg")
	testModel(tester, "SOS-GOFAST-MD-DE02", "SOS-GOFAST-MD-DE02", "GOFASTv2_front_thumb.jpg", "GOFASTv2_back_thumb.jpg")
	testModel(tester, "SOS-GOFAST-HV-DE02", "SOS-GOFAST-HV-DE02", "GOFASTv2_front_thumb.jpg", "GOFASTv2_back_thumb.jpg")
}

func testStatus(tester *testing.T,
	enhancedStatusEnabled bool,
	nodeStatus string,
	connectionStatus string,
	raidStatus string,
	processStatus string,
	eventstoreStatus string,
	restartNeeded int,
	expectedStatus string,
) {
	node := NewNode("")
	node.Status = nodeStatus
	node.ConnectionStatus = connectionStatus
	node.RaidStatus = raidStatus
	node.ProcessStatus = processStatus
	node.EventstoreStatus = eventstoreStatus
	node.OsNeedsRestart = restartNeeded
	result := node.UpdateOverallStatus(enhancedStatusEnabled)
	shouldChange := nodeStatus != expectedStatus
	assert.Equal(tester, shouldChange, result)
	assert.Equal(tester, expectedStatus, node.Status)
}

func TestUpdateNodeStatusAllUnknown(tester *testing.T) {
	// If all component statuses are unknown then the node's overall status is fault, regardless of current status.
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
}

func TestUpdateNodeStatusOneNotUnknown(tester *testing.T) {
	// If only one status is not unknown then must be in fault state.
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 1, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, 0, NodeStatusFault)

	testStatus(tester, true, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, 0, NodeStatusFault)

	testStatus(tester, true, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, 0, NodeStatusFault)
}

func TestUpdateImportNodeStatusOneNotUnknown(tester *testing.T) {
	// If only one status is not unknown then must be in fault state.
	testStatus(tester, false, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusOk)
	testStatus(tester, false, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, 0, NodeStatusFault)

	testStatus(tester, false, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusOk)
	testStatus(tester, false, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, 0, NodeStatusFault)

	testStatus(tester, false, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusOk)
	testStatus(tester, false, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, false, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, 0, NodeStatusFault)
}

func TestUpdateNodeStatusMultipleNotUnknownOkFirst(tester *testing.T) {
	// If an earlier component status is Ok then the subsequent status becomes the overall status, regardless of current status.
	testStatus(tester, true, NodeStatusUnknown, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusOk)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusOk, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusOk)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusOk, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusOk, NodeStatusFault, NodeStatusFault, 0, NodeStatusFault)

	testStatus(tester, true, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusOk)
	testStatus(tester, true, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusOk)
	testStatus(tester, true, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, 0, NodeStatusFault)

	testStatus(tester, true, NodeStatusFault, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusOk)
	testStatus(tester, true, NodeStatusFault, NodeStatusOk, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusOk)
	testStatus(tester, true, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, 0, NodeStatusFault)
}

func TestUpdateNodeStatusMultipleNotUnknownFaultFirst(tester *testing.T) {
	// If an earlier component status is Fault then the subsequent status remains Fault, regardless of current status.
	testStatus(tester, true, NodeStatusUnknown, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusFault, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusFault, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusUnknown, NodeStatusUnknown, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)

	testStatus(tester, true, NodeStatusOk, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusFault, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusFault, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusOk, NodeStatusUnknown, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)

	testStatus(tester, true, NodeStatusFault, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusFault, NodeStatusOk, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusFault, NodeStatusOk, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, NodeStatusOk, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, NodeStatusFault, NodeStatusUnknown, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusOk, 0, NodeStatusFault)
	testStatus(tester, true, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, NodeStatusUnknown, NodeStatusFault, 0, NodeStatusFault)
}

func TestUpdateNodeStatusPending(tester *testing.T) {
	testStatus(tester, true, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusPending, 0, NodeStatusPending)
	testStatus(tester, true, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusOk, NodeStatusOk, 1, NodeStatusRestart)
	testStatus(tester, true, NodeStatusPending, NodeStatusFault, NodeStatusOk, NodeStatusOk, NodeStatusOk, 1, NodeStatusFault)
}

func TestIsProcessRunning(tester *testing.T) {
	node := NewNode("")
	assert.False(tester, node.IsProcessRunning("so-test"))
	node.ProcessJson = "{}"
	assert.False(tester, node.IsProcessRunning("so-test"))
	node.ProcessJson = `{"containers":[{"Name":"so-foo", "Status":"running"}]}`
	assert.False(tester, node.IsProcessRunning("so-test"))
	node.ProcessJson = `{"containers":[{"Name":"so-test", "Status":"running"}]}`
	assert.True(tester, node.IsProcessRunning("so-test"))
}

func TestNonCriticalNode(tester *testing.T) {
	roles := []struct {
		role            string
		nonCriticalNode bool
	}{
		{NodeRoleDesktop, true},
		{NodeRoleIdh, true},
		{"so-eval", false},
		{"so-manager", false},
		{"so-standalone", false},
		{"so-sensor", false},
		{"", false},
	}

	for _, r := range roles {
		for _, enhanced := range []bool{false, true} {
			node := NewNode("")
			node.Role = r.role
			node.UpdateOverallStatus(enhanced)
			assert.Equal(tester, r.nonCriticalNode, node.NonCriticalNode)
		}
	}
}

func TestIsManager(tester *testing.T) {
	node := NewNode("")
	assert.False(tester, node.IsManager())
	node.Role = "so-standalone"
	assert.True(tester, node.IsManager())
	node.Role = "so-manager"
	assert.True(tester, node.IsManager())
	node.Role = "so-eval"
	assert.True(tester, node.IsManager())
	node.Role = "so-import"
	assert.True(tester, node.IsManager())
	node.Role = "so-managersearch"
	assert.True(tester, node.IsManager())
	node.Role = "so-sensor"
	assert.False(tester, node.IsManager())
}

func TestIsPureManager(tester *testing.T) {
	node := NewNode("")
	for _, role := range []string{"so-manager", "so-managerhype"} {
		node.Role = role
		assert.True(tester, node.IsPureManager(), role)
	}
	for _, role := range []string{"so-standalone", "so-managersearch", "so-eval", "so-import", "so-searchnode", "so-receiver", "so-heavynode", "so-sensor", "so-fleet", "so-idh", "so-hypervisor", "manager", ""} {
		node.Role = role
		assert.False(tester, node.IsPureManager(), role)
	}
}

func TestHasMonitorInterface(tester *testing.T) {
	node := NewNode("")
	for _, role := range []string{"so-eval", "so-standalone", "so-sensor", "so-heavynode"} {
		node.Role = role
		assert.True(tester, node.HasMonitorInterface(), role)
	}
	for _, role := range []string{"so-manager", "so-import", "so-searchnode", "so-idh", "sensor", ""} {
		node.Role = role
		assert.False(tester, node.HasMonitorInterface(), role)
	}
}
