package assistant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/util"

	"golang.org/x/text/unicode/norm"
)

const (
	toolProblemParameterInvalid = "PARAMETER_INVALID"
	toolProblemNameInUse        = "NAME_IN_USE"
	toolProblemNotFound         = "NOT_FOUND"
)

// toolProblem tells the model why a write tool saved nothing, so it can fix the call.
type toolProblem struct {
	Code   string   `json:"code"`
	Field  string   `json:"field"`
	Value  string   `json:"value"`
	Ids    []string `json:"ids"` // never null
	Reason string   `json:"reason"`
}

func invalidParameter(field string, value string, reason string) *toolProblem {
	return &toolProblem{Code: toolProblemParameterInvalid, Field: field, Value: value, Reason: reason}
}

func invisibleCharacterProblem(field string, value string, allowed ...rune) *toolProblem {
	r, position := util.FindInvisibleRune(value, allowed...)
	if position == 0 {
		return nil
	}
	codePoint := fmt.Sprintf("U+%04X", r)
	return invalidParameter(field, codePoint, fmt.Sprintf("remove %s at character %d; invisible characters aren't allowed", codePoint, position))
}

func normalizeToolName(name string) string {
	return strings.Join(strings.Fields(norm.NFC.String(util.RemoveInvisibleRunes(name))), " ")
}

// decodeToolArgs returns the call's non-null arguments; strict mode sends null for unchanged. Keys
// not spelled exactly as schema properties are refused, since Go's decoder matches ignoring case.
func decodeToolArgs(params json.RawMessage, schema model.JSONSchema) (map[string]json.RawMessage, *toolProblem) {
	raw := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(params)) > 0 {
		if err := json.Unmarshal(params, &raw); err != nil {
			return nil, invalidParameter("", "", err.Error())
		}
	}

	for _, key := range slices.Sorted(maps.Keys(raw)) {
		if bytes.Equal(raw[key], []byte("null")) {
			delete(raw, key)
		} else if _, found := schema.Json.Properties[key]; !found {
			return nil, invalidParameter(key, "", "not a parameter of this tool")
		}
	}

	if raw == nil {
		raw = map[string]json.RawMessage{}
	}
	return raw, nil
}

func parseRangeAllowRelative(rangeStart string, rangeEnd string, rangeFormat string) string {
	start := "-24h"
	end := "now"
	format := "2006/01/02 3:04:05 PM"

	if rangeStart != "" {
		start = rangeStart
	}
	if rangeEnd != "" {
		end = rangeEnd
	}
	if rangeFormat != "" {
		format = rangeFormat
	}

	var startFormatted, endFormatted string

	// Parse and format times
	startParsed, err := time.Parse(format, start)
	if err != nil {
		startFormatted = util.ParseRelativeTimeString(start)
	} else {
		startFormatted = util.FormatSOTime(startParsed)
	}

	endParsed, err := time.Parse(format, end)
	if err != nil {
		endFormatted = util.ParseRelativeTimeString(end)
	} else {
		endFormatted = util.FormatSOTime(endParsed)
	}

	return fmt.Sprintf("%s - %s", startFormatted, endFormatted)
}

func populateOverridesFromMaps(inputMaps []map[string]any, includeTimes bool) []*model.Override {

	var populatedOverrides []*model.Override

	for _, overrideMap := range inputMaps {
		override := &model.Override{}

		if v, ok := overrideMap["type"].(string); ok {
			override.Type = model.OverrideType(v)
		}
		if v, ok := overrideMap["isEnabled"].(bool); ok {
			override.IsEnabled = v
		}
		if v, ok := overrideMap["note"].(string); ok {
			override.Note = v
		}
		if includeTimes {
			if v, ok := overrideMap["createdAt"].(string); ok {
				if t, err := time.Parse(time.RFC3339, v); err == nil {
					override.CreatedAt = t
				}
			}

			if v, ok := overrideMap["updatedAt"].(string); ok {
				if t, err := time.Parse(time.RFC3339, v); err == nil {
					override.UpdatedAt = t
				}
			}
		}
		if v, ok := overrideMap["regex"].(string); ok {
			override.Regex = &v
		}
		if v, ok := overrideMap["value"].(string); ok {
			override.Value = &v
		}
		if v, ok := overrideMap["track"].(string); ok {
			override.Track = &v
		}
		if v, ok := overrideMap["ip"].(string); ok {
			override.IP = &v
		}
		if v, ok := overrideMap["thresholdType"].(string); ok {
			override.ThresholdType = &v
		}
		if v, ok := overrideMap["count"].(float64); ok {
			count := int(v)
			override.Count = &count
		}
		if v, ok := overrideMap["seconds"].(float64); ok {
			seconds := int(v)
			override.Seconds = &seconds
		}
		if v, ok := overrideMap["customFilter"].(string); ok {
			override.CustomFilter = &v
		}
		populatedOverrides = append(populatedOverrides, override)
	}

	return populatedOverrides
}
