// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package migrations

import (
	"context"
	"fmt"
	"slices"

	"github.com/apex/log"

	"github.com/security-onion-solutions/securityonion-soc/model"
)

// LegacyTuningSkill is reserved while migrateTo350 ships, since it treats any stored Tuning as the 3.4 skill.
const LegacyTuningSkill = "Tuning"

const manageDetectionsSkill = "ManageDetections"

// SkillsAddedIn350 are built-in in 3.5 only, so a stored entry without the system flag is a
// 3.4 custom skill. Until migrateTo350 succeeds, unmigrated data could grant them.
var SkillsAddedIn350 = []string{manageDetectionsSkill, "ManageReports", "Schedules", "ManageSchedules"}

func isShadowedCustomSkill(s model.StoredSkill) bool {
	return !s.System && slices.Contains(SkillsAddedIn350, s.Name)
}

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

	shadowed := slices.DeleteFunc(slices.Clone(skills), func(s model.StoredSkill) bool { return !isShadowedCustomSkill(s) })
	shadowedNames := []string{}
	holders := map[string][]string{}
	for _, s := range shadowed {
		shadowedNames = append(shadowedNames, s.Name)
		for _, a := range agents {
			if slices.Contains(a.AllowedSkills, s.Name) {
				holders[s.Name] = append(holders[s.Name], a.Name)
			}
		}
	}
	stale := append([]string{LegacyTuningSkill}, shadowedNames...)

	if slices.ContainsFunc(agents, func(a model.StoredAgent) bool {
		return slices.ContainsFunc(a.AllowedSkills, func(granted string) bool { return slices.Contains(stale, granted) })
	}) {
		err = settings.UpdateAgents(ctx, func(agents []model.StoredAgent) []model.StoredAgent {
			for i := range agents {
				agents[i].AllowedSkills = slices.DeleteFunc(agents[i].AllowedSkills, func(granted string) bool { return slices.Contains(shadowedNames, granted) })
			}
			return renameTuningGrants(agents)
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

	for _, s := range shadowed {
		log.FromContext(ctx).WithFields(log.Fields{
			"skillName":  s.Name,
			"tools":      s.Tools,
			"persona":    s.Persona,
			"enabled":    s.Enabled == nil || *s.Enabled,
			"agentNames": holders[s.Name],
		}).Error("deleted a custom skill saved before 3.5 under what is now a built-in skill name, and removed it from agents; recreate it under another name")
	}

	return nil
}

func migrateStoredSkills(skills []model.StoredSkill) []model.StoredSkill {
	manageSaved := slices.ContainsFunc(skills, func(s model.StoredSkill) bool { return s.Name == manageDetectionsSkill && s.System })

	out := make([]model.StoredSkill, 0, len(skills))
	for _, s := range skills {
		switch {
		case s.Name == LegacyTuningSkill:
			if !manageSaved {
				out = append(out, model.StoredSkill{Name: manageDetectionsSkill, Enabled: s.Enabled, Persona: s.Persona, System: true})
			}
		case !isShadowedCustomSkill(s):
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
