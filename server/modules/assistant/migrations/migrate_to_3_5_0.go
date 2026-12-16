// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package migrations

import (
	"context"
	"fmt"
	"slices"

	"github.com/security-onion-solutions/securityonion-soc/model"
)

// LegacyTuningSkill is reserved while migrateTo350 ships, since it treats any stored Tuning as the 3.4 skill.
const LegacyTuningSkill = "Tuning"

const manageDetectionsSkill = "ManageDetections"

// Built-in in 3.5 only, so a stored entry without the system flag is a 3.4 custom skill.
var skillsAddedIn350 = []string{manageDetectionsSkill, "ManageReports", "Schedules", "ManageSchedules"}

// migrateTo350 rewrites the 3.4 skills that 3.5 renamed or made built-in. Agents are
// written first, so a failed skills write never leaves a 3.4 grant resolving to a built-in.
func migrateTo350(ctx context.Context, settings Settings) error {
	skills, err := settings.ReadSkills(ctx)
	if err != nil {
		return fmt.Errorf("reading skills: %w", err)
	}
	agents, err := settings.ReadAgents(ctx)
	if err != nil {
		return fmt.Errorf("reading agents: %w", err)
	}

	shadowed, shadowedNames, holders := findShadowedSkills(skills, agents, skillsAddedIn350)
	stale := append([]string{LegacyTuningSkill}, shadowedNames...)

	if slices.ContainsFunc(agents, func(a model.StoredAgent) bool {
		return slices.ContainsFunc(a.AllowedSkills, func(granted string) bool { return slices.Contains(stale, granted) })
	}) {
		err = settings.UpdateAgents(ctx, func(agents []model.StoredAgent) []model.StoredAgent {
			return renameTuningGrants(withoutGrants(agents, shadowedNames))
		})
		if err != nil {
			return fmt.Errorf("migrating skill grants: %w", err)
		}
	}

	if !slices.ContainsFunc(skills, func(s model.StoredSkill) bool { return slices.Contains(stale, s.Name) }) {
		return nil
	}

	if err = settings.UpdateSkills(ctx, migrateStoredSkills); err != nil {
		return fmt.Errorf("migrating skills: %w", err)
	}

	logDeletedSkills(ctx, "3.5.0", shadowed, holders)

	return nil
}

func migrateStoredSkills(skills []model.StoredSkill) []model.StoredSkill {
	manageSaved := slices.ContainsFunc(skills, func(s model.StoredSkill) bool { return s.Name == manageDetectionsSkill && s.IsSystem })

	out := make([]model.StoredSkill, 0, len(skills))
	for _, s := range skills {
		switch {
		case s.Name == LegacyTuningSkill:
			if !manageSaved {
				out = append(out, model.StoredSkill{Name: manageDetectionsSkill, Enabled: s.Enabled, Persona: s.Persona, IsSystem: true})
			}
		case !isShadowedCustomSkill(s, skillsAddedIn350):
			out = append(out, s)
		}
	}

	return out
}

func renameTuningGrants(agents []model.StoredAgent) []model.StoredAgent {
	for i := range agents {
		granted := agents[i].AllowedSkills
		idx := slices.Index(granted, LegacyTuningSkill)
		if idx < 0 {
			continue
		}

		if slices.Contains(granted, manageDetectionsSkill) {
			agents[i].AllowedSkills = slices.Delete(granted, idx, idx+1)
		} else {
			granted[idx] = manageDetectionsSkill
		}
	}

	return agents
}
