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

func TestVerifyClientParameters(tester *testing.T) {
	params := &ClientParameters{}
	err := params.Verify()
	assert.Nil(tester, err)
	assert.Zero(tester, params.WebSocketTimeoutMs)
	assert.Zero(tester, params.TipTimeoutMs)
	assert.Zero(tester, params.ApiTimeoutMs)
	assert.Zero(tester, params.CacheExpirationMs)
	assert.False(tester, params.CasesEnabled)
	assert.False(tester, params.DetectionsEnabled)
	verifyInitialHuntingParams(tester, &params.HuntingParams)
	verifyInitialHuntingParams(tester, &params.AlertingParams.HuntingParameters)
	verifyInitialHuntingParams(tester, &params.CasesParams)
	verifyInitialHuntingParams(tester, &params.DashboardsParams)
}

func TestVerifyHuntingParams(tester *testing.T) {
	params := &HuntingParameters{}
	err := params.Verify()
	assert.Nil(tester, err)
	verifyInitialHuntingParams(tester, params)
}

func verifyInitialHuntingParams(tester *testing.T, params *HuntingParameters) {
	assert.Equal(tester, DEFAULT_GROUP_FETCH_LIMIT, params.GroupFetchLimit)
	assert.Equal(tester, DEFAULT_EVENT_FETCH_LIMIT, params.EventFetchLimit)
	assert.Equal(tester, DEFAULT_RELATIVE_TIME_VALUE, params.RelativeTimeValue)
	assert.Equal(tester, DEFAULT_RELATIVE_TIME_UNIT, params.RelativeTimeUnit)
	assert.Equal(tester, DEFAULT_SAFE_STRING_MAX_LENGTH, params.SafeStringMaxLength)
	assert.Equal(tester, DEFAULT_CHART_LABEL_MAX_LENGTH, params.ChartLabelMaxLength)
	assert.Equal(tester, DEFAULT_CHART_LABEL_OTHER_LIMIT, params.ChartLabelOtherLimit)
	assert.Equal(tester, DEFAULT_CHART_LABEL_FIELD_SEPARATOR, params.ChartLabelFieldSeparator)
	assert.Equal(tester, 0, params.MostRecentlyUsedLimit)
	assert.Equal(tester, false, params.EscalateRelatedEventsEnabled)
	assert.Equal(tester, false, params.EscalateEnabled)
	assert.Equal(tester, false, params.AggregationActionsEnabled)
}

func TestCombineEmptyDeprecatedLinkIntoEmptyLinks(tester *testing.T) {
	action := &HuntingAction{}
	params := &HuntingParameters{}
	params.Actions = append(params.Actions, action)
	params.combineDeprecatedLinkIntoLinks()
	assert.Len(tester, action.Links, 0)
}

func TestCombineDeprecatedLinkIntoEmptyLinks(tester *testing.T) {
	action := &HuntingAction{}
	params := &HuntingParameters{}
	params.Actions = append(params.Actions, action)
	params.combineDeprecatedLinkIntoLinks()
	assert.Len(tester, action.Links, 0)

	action.Link = "test"
	params.combineDeprecatedLinkIntoLinks()
	assert.Len(tester, action.Links, 1)
	assert.Len(tester, action.Link, 0)
}

func TestCombineDeprecatedLinkIntoNonEmptyLinks(tester *testing.T) {
	action := &HuntingAction{}
	params := &HuntingParameters{}
	params.Actions = append(params.Actions, action)
	params.combineDeprecatedLinkIntoLinks()

	action.Link = "test"
	action.Links = append(action.Links, "new-item")
	params.combineDeprecatedLinkIntoLinks()
	assert.Len(tester, action.Links, 2)
	assert.Len(tester, action.Link, 0)
}

func TestVerifyCaseParams(tester *testing.T) {
	params := &CaseParameters{}
	params.MostRecentlyUsedLimit = -1
	err := params.Verify()
	assert.Nil(tester, err)
	assert.Equal(tester, params.MostRecentlyUsedLimit, 0)
}

func TestVerifyDetectionsParams(t *testing.T) {
	params := &DetectionsParameters{}
	err := params.Verify()
	assert.Nil(t, err)
	verifyInitialHuntingParams(t, &params.HuntingParameters)
}

func TestModelParameters_UnmarshalJSON(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    ModelParameters
		wantErr bool
	}{
		{
			name: "normal integers",
			input: `{
				"id": "abc",
				"displayName": "Normal",
				"contextLimitSmall": 512,
				"contextLimitLarge": 2048,
				"charsPerTokenEstimate": 3.6,
				"lowBalanceColorAlert": 7
			}`,
			want: ModelParameters{
				ID:                    "abc",
				DisplayName:           "Normal",
				ContextLimitSmall:     512,
				ContextLimitLarge:     2048,
				CharsPerTokenEstimate: 3.6,
				LowBalanceColorAlert:  7,
			},
		},
		{
			name: "scientific notation as strings",
			input: `{
				"id": "sci",
				"displayName": "Sci Notation",
				"contextLimitSmall": "1e3",
				"contextLimitLarge": "2e6",
				"lowBalanceColorAlert": "3e4"
			}`,
			want: ModelParameters{
				ID:                   "sci",
				DisplayName:          "Sci Notation",
				ContextLimitSmall:    1000,
				ContextLimitLarge:    2000000,
				LowBalanceColorAlert: 30000,
			},
		},
		{
			name: "string integers",
			input: `{
				"id": "str",
				"displayName": "String Ints",
				"contextLimitSmall": "1234",
				"contextLimitLarge": "5678",
				"lowBalanceColorAlert": "9"
			}`,
			want: ModelParameters{
				ID:                   "str",
				DisplayName:          "String Ints",
				ContextLimitSmall:    1234,
				ContextLimitLarge:    5678,
				LowBalanceColorAlert: 9,
			},
		},
		{
			name: "mixed numeric and string",
			input: `{
				"id": "mix",
				"displayName": "Mixed",
				"contextLimitSmall": 8000,
				"contextLimitLarge": "9e3",
				"lowBalanceColorAlert": "4"
			}`,
			want: ModelParameters{
				ID:                   "mix",
				DisplayName:          "Mixed",
				ContextLimitSmall:    8000,
				ContextLimitLarge:    9000,
				LowBalanceColorAlert: 4,
			},
		},
		{
			name: "invalid numeric string",
			input: `{
				"id": "bad",
				"displayName": "Invalid",
				"contextLimitSmall": "notanumber",
				"contextLimitLarge": "1e2"
			}`,
			wantErr: true,
		},
		{
			name: "missing context fields should default to zero",
			input: `{
				"id": "missing",
				"displayName": "Missing Fields"
			}`,
			want: ModelParameters{
				ID:                    "missing",
				DisplayName:           "Missing Fields",
				ContextLimitSmall:     0,
				ContextLimitLarge:     0,
				CharsPerTokenEstimate: 0,
				LowBalanceColorAlert:  0,
			},
		},
		{
			name: "weird types",
			input: `{
				"id": "weird",
				"displayName": "Weird Types",
				"contextLimitSmall": false,
				"contextLimitLarge": true,
				"lowBalanceColorAlert": undefined
			}`,
			wantErr: true,
		},
		{
			name: "missing optional lowBalanceColorAlert should default to zero",
			input: `{
				"id": "abc",
				"displayName": "Normal",
				"contextLimitSmall": 512,
				"contextLimitLarge": 2048
			}`,
			want: ModelParameters{
				ID:                   "abc",
				DisplayName:          "Normal",
				ContextLimitSmall:    512,
				ContextLimitLarge:    2048,
				LowBalanceColorAlert: 0,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got ModelParameters
			err := json.Unmarshal([]byte(tt.input), &got)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestModelParameters_Selector(t *testing.T) {
	named := &ModelParameters{ID: "gemini-3.5-flash", DisplayName: "Agent Gemini", Adapter: "Gemini"}
	assert.Equal(t, "gemini-3.5-flash@Gemini", named.Selector())

	unnamed := &ModelParameters{ID: "qwen/qwen2.5-small", Adapter: "MyOpenAIChatAdapter"}
	assert.Equal(t, "qwen/qwen2.5-small@MyOpenAIChatAdapter", unnamed.Selector())
}

func TestGridParametersRecommendedAlarms(t *testing.T) {
	data := `{"maxUploadSize": 10, "recommendedAlarms": [
		{"name": "Root Disk Usage", "metric": "disk", "metricKey": "disk_used_root", "operator": "gt", "threshold": "95", "severity": "critical"},
		{"name": "Low PCAP Retention", "metric": "pcap_retention", "operator": "lt", "threshold": 1, "enabled": true}
	]}`

	var params GridParameters
	err := json.Unmarshal([]byte(data), &params)
	assert.NoError(t, err)
	assert.Len(t, params.RecommendedAlarms, 2)
	assert.Equal(t, "Root Disk Usage", params.RecommendedAlarms[0]["name"])
	assert.Equal(t, "95", params.RecommendedAlarms[0]["threshold"])
	assert.Equal(t, "Low PCAP Retention", params.RecommendedAlarms[1]["name"])
	assert.Equal(t, float64(1), params.RecommendedAlarms[1]["threshold"])
	assert.Equal(t, true, params.RecommendedAlarms[1]["enabled"])
}
