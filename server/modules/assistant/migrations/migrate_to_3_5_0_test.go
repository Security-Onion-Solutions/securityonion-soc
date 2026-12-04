// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package migrations

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"

	"github.com/security-onion-solutions/securityonion-soc/model"

	"github.com/stretchr/testify/assert"
)

type fakeSettings struct {
	skills     []model.StoredSkill
	agents     []model.StoredAgent
	writes     int
	failSkills bool
	failAgents bool
}

var errUnavailable = errors.New("unavailable")

func (f *fakeSettings) ReadSkills(ctx context.Context) ([]model.StoredSkill, error) {
	return slices.Clone(f.skills), nil
}

func (f *fakeSettings) ReadAgents(ctx context.Context) ([]model.StoredAgent, error) {
	return slices.Clone(f.agents), nil
}

func (f *fakeSettings) UpdateSkills(ctx context.Context, mutate func([]model.StoredSkill) []model.StoredSkill) error {
	if f.failSkills {
		return errUnavailable
	}
	f.skills = mutate(slices.Clone(f.skills))
	f.writes++
	return nil
}

func (f *fakeSettings) UpdateAgents(ctx context.Context, mutate func([]model.StoredAgent) []model.StoredAgent) error {
	if f.failAgents {
		return errUnavailable
	}
	f.agents = mutate(slices.Clone(f.agents))
	f.writes++
	return nil
}

func enabled(v bool) *bool { return &v }

func scoutGranted(skills ...string) []model.StoredAgent {
	return []model.StoredAgent{{Name: "Scout", AllowedSkills: skills}}
}

func TestMigrateTo350(t *testing.T) {
	tests := map[string]struct {
		skills     []model.StoredSkill
		scout      []string
		wantSkills []model.StoredSkill
		wantScout  []string
		wantLogged []any
	}{
		"an edited Tuning becomes the flagged ManageDetections": {
			skills:     []model.StoredSkill{{Name: "Tuning", Enabled: enabled(false), Persona: "be careful"}},
			scout:      []string{"Hunt", "Tuning"},
			wantSkills: []model.StoredSkill{{Name: "ManageDetections", Enabled: enabled(false), Persona: "be careful", System: true}},
			wantScout:  []string{"Hunt", "ManageDetections"},
		},
		"a saved ManageDetections wins over Tuning": {
			skills: []model.StoredSkill{
				{Name: "Tuning", Enabled: enabled(false)},
				{Name: "ManageDetections", Enabled: enabled(true), Persona: "newer", System: true},
			},
			scout:      []string{"ManageDetections", "Tuning"},
			wantSkills: []model.StoredSkill{{Name: "ManageDetections", Enabled: enabled(true), Persona: "newer", System: true}},
			wantScout:  []string{"ManageDetections"},
		},
		"3.4 custom skills under built-in names are deleted, with or without tools": {
			skills: []model.StoredSkill{
				{Name: "ManageReports", Tools: []string{"query_reports"}},
				{Name: "Schedules"},
				{Name: "Mine", Tools: []string{"query_events"}},
			},
			scout:      []string{"Hunt", "ManageReports", "Schedules", "Mine"},
			wantSkills: []model.StoredSkill{{Name: "Mine", Tools: []string{"query_events"}}},
			wantScout:  []string{"Hunt", "Mine"},
			wantLogged: []any{"ManageReports", "Schedules"},
		},
		"a 3.4 custom ManageDetections does not block Tuning": {
			skills: []model.StoredSkill{
				{Name: "Tuning", Enabled: enabled(false)},
				{Name: "ManageDetections", Tools: []string{"query_detections"}},
			},
			scout:      []string{"Tuning", "ManageDetections"},
			wantSkills: []model.StoredSkill{{Name: "ManageDetections", Enabled: enabled(false), System: true}},
			wantScout:  []string{"ManageDetections"},
			wantLogged: []any{"ManageDetections"},
		},
		"only grants to migrate": {
			scout:     []string{"Hunt", "Tuning"},
			wantScout: []string{"Hunt", "ManageDetections"},
		},
		"nothing to migrate": {
			skills:     []model.StoredSkill{{Name: "ManageReports", System: true}},
			scout:      []string{"Hunt", "ManageReports"},
			wantSkills: []model.StoredSkill{{Name: "ManageReports", System: true}},
			wantScout:  []string{"Hunt", "ManageReports"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			settings := &fakeSettings{skills: tc.skills, agents: scoutGranted(tc.scout...)}
			h := memory.New()
			ctx := log.NewContext(context.Background(), &log.Logger{Handler: h, Level: log.DebugLevel})

			Run(ctx, settings)
			writes := settings.writes
			Run(ctx, settings)

			assert.Equal(t, writes, settings.writes, "a second start has nothing to migrate")
			assert.Equal(t, tc.wantSkills, settings.skills)
			assert.Equal(t, tc.wantScout, settings.agents[0].AllowedSkills)

			var logged []any
			for _, e := range h.Entries {
				if e.Level == log.ErrorLevel {
					logged = append(logged, e.Fields.Get("skillName"))
				}
			}
			assert.Equal(t, tc.wantLogged, logged)
		})
	}
}

func TestMigrateTo350KeepsSkillsWhenAgentsWriteFails(t *testing.T) {
	skills := []model.StoredSkill{{Name: "ManageReports", Tools: []string{"query_reports"}}}
	settings := &fakeSettings{skills: skills, agents: scoutGranted("ManageReports"), failAgents: true}

	Run(context.Background(), settings)

	assert.Equal(t, skills, settings.skills)
	assert.Zero(t, settings.writes)
}

func TestMigrateTo350FinishesAfterSkillsWriteFails(t *testing.T) {
	settings := &fakeSettings{
		skills: []model.StoredSkill{
			{Name: "Tuning", Enabled: enabled(false)},
			{Name: "ManageReports", Tools: []string{"query_reports"}},
		},
		agents:     scoutGranted("Tuning", "ManageReports"),
		failSkills: true,
	}

	Run(context.Background(), settings)
	assert.Equal(t, []string{"ManageDetections"}, settings.agents[0].AllowedSkills)
	assert.Equal(t, "Tuning", settings.skills[0].Name)

	settings.failSkills = false
	Run(context.Background(), settings)

	assert.Equal(t, []string{"ManageDetections"}, settings.agents[0].AllowedSkills)
	assert.Equal(t, []model.StoredSkill{{Name: "ManageDetections", Enabled: enabled(false), System: true}}, settings.skills)
}
