// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package migrations

import (
	"context"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"

	"github.com/security-onion-solutions/securityonion-soc/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigrateTo400(t *testing.T) {
	tests := map[string]struct {
		skills     []model.StoredSkill
		scout      []string
		wantSkills []model.StoredSkill
		wantScout  []string
		wantWrites int
		wantLogged []any
	}{
		"a custom Alarms skill and its grants are deleted": {
			skills: []model.StoredSkill{
				{Name: "Alarms", Tools: []string{"query_events"}, Persona: "watch the grid"},
				{Name: "Mine", Tools: []string{"query_events"}},
			},
			scout:      []string{"Hunt", "Alarms", "Mine"},
			wantSkills: []model.StoredSkill{{Name: "Mine", Tools: []string{"query_events"}}},
			wantScout:  []string{"Hunt", "Mine"},
			wantWrites: 2,
			wantLogged: []any{"Alarms"},
		},
		"an ungranted custom Alarms skill is deleted without an agents write": {
			skills:     []model.StoredSkill{{Name: "Alarms"}},
			scout:      []string{"Hunt"},
			wantSkills: []model.StoredSkill{},
			wantScout:  []string{"Hunt"},
			wantWrites: 1,
			wantLogged: []any{"Alarms"},
		},
		"a custom ManageAlarms skill and its grants are deleted": {
			skills:     []model.StoredSkill{{Name: "ManageAlarms", Tools: []string{"query_events"}}},
			scout:      []string{"ManageAlarms", "Hunt"},
			wantSkills: []model.StoredSkill{},
			wantScout:  []string{"Hunt"},
			wantWrites: 2,
			wantLogged: []any{"ManageAlarms"},
		},
		"a saved built-in Alarms is left alone": {
			skills:     []model.StoredSkill{{Name: "Alarms", Enabled: enabled(false), IsSystem: true}},
			scout:      []string{"Alarms"},
			wantSkills: []model.StoredSkill{{Name: "Alarms", Enabled: enabled(false), IsSystem: true}},
			wantScout:  []string{"Alarms"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			settings := &fakeSettings{skills: tc.skills, agents: scoutGranted(tc.scout...)}
			h := memory.New()
			ctx := log.NewContext(context.Background(), &log.Logger{Handler: h, Level: log.DebugLevel})

			_, err := Run(ctx, settings)
			require.NoError(t, err)
			assert.Equal(t, tc.wantWrites, settings.writes)
			_, err = Run(ctx, settings)
			require.NoError(t, err)

			assert.Equal(t, tc.wantWrites, settings.writes, "a second start has nothing to migrate")
			assert.Equal(t, tc.wantSkills, settings.skills)
			assert.Equal(t, tc.wantScout, settings.agents[0].AllowedSkills)

			var logged []any
			for _, e := range h.Entries {
				if e.Level == log.ErrorLevel {
					logged = append(logged, e.Fields.Get("deletedSkillName"))
					assert.Equal(t, "4.0.0", e.Fields.Get("migrationVersion"))
				}
			}
			assert.Equal(t, tc.wantLogged, logged)
		})
	}
}

func TestMigrateTo400KeepsSkillWhenAgentsWriteFails(t *testing.T) {
	skills := []model.StoredSkill{{Name: "Alarms", Tools: []string{"query_events"}}}
	settings := &fakeSettings{skills: skills, agents: scoutGranted("Alarms"), failAgents: true}

	held, err := Run(context.Background(), settings)

	assert.ErrorIs(t, err, errUnavailable)
	assert.ErrorContains(t, err, "4.0.0")
	assert.Equal(t, skillsAddedIn400, held)
	assert.Zero(t, settings.writes)
	assert.Equal(t, skills, settings.skills)
	assert.Equal(t, []string{"Alarms"}, settings.agents[0].AllowedSkills)
}

func TestMigrateTo400FinishesAfterSkillsWriteFails(t *testing.T) {
	settings := &fakeSettings{
		skills:     []model.StoredSkill{{Name: "Alarms", Tools: []string{"query_events"}}},
		agents:     scoutGranted("Hunt", "Alarms"),
		failSkills: true,
	}
	h := memory.New()
	ctx := log.NewContext(context.Background(), &log.Logger{Handler: h, Level: log.DebugLevel})

	held, err := Run(ctx, settings)
	assert.ErrorIs(t, err, errUnavailable)
	assert.Equal(t, skillsAddedIn400, held)
	assert.Equal(t, []string{"Hunt"}, settings.agents[0].AllowedSkills)
	assert.Equal(t, "Alarms", settings.skills[0].Name)

	require.Len(t, h.Entries, 1)
	assert.Equal(t, log.WarnLevel, h.Entries[0].Level)
	assert.Equal(t, "Alarms", h.Entries[0].Fields.Get("removedGrantSkillName"))
	assert.Equal(t, []string{"Scout"}, h.Entries[0].Fields.Get("removedGrantAgentNames"))

	settings.failSkills = false
	_, err = Run(context.Background(), settings)

	require.NoError(t, err)
	assert.Equal(t, []string{"Hunt"}, settings.agents[0].AllowedSkills)
	assert.Empty(t, settings.skills)
}
