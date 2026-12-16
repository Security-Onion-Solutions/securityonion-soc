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

var skillsAddedIn400 = []string{"Alarms", "ManageAlarms"}

// migrateTo400 deletes custom skills saved under names 4.0 made built-in. Agents are written
// first, so a failed skills write never leaves a custom grant resolving to a built-in.
func migrateTo400(ctx context.Context, settings Settings) error {
	skills, err := settings.ReadSkills(ctx)
	if err != nil {
		return fmt.Errorf("reading skills: %w", err)
	}
	agents, err := settings.ReadAgents(ctx)
	if err != nil {
		return fmt.Errorf("reading agents: %w", err)
	}

	shadowed, names, holders := findShadowedSkills(skills, agents, skillsAddedIn400)
	if len(shadowed) == 0 {
		return nil
	}

	if len(holders) > 0 {
		err = settings.UpdateAgents(ctx, func(agents []model.StoredAgent) []model.StoredAgent {
			return withoutGrants(agents, names)
		})
		if err != nil {
			return fmt.Errorf("removing skill grants: %w", err)
		}
		// Logged now: if the skills write fails, the next start no longer sees the holders.
		for name, agentNames := range holders {
			log.FromContext(ctx).WithFields(log.Fields{
				"migrationVersion":       "4.0.0",
				"removedGrantSkillName":  name,
				"removedGrantAgentNames": agentNames,
			}).Warn("removed a custom skill's grants from agents before deleting the skill")
		}
	}

	err = settings.UpdateSkills(ctx, func(skills []model.StoredSkill) []model.StoredSkill {
		return slices.DeleteFunc(skills, func(s model.StoredSkill) bool { return isShadowedCustomSkill(s, skillsAddedIn400) })
	})
	if err != nil {
		return fmt.Errorf("deleting skills: %w", err)
	}

	logDeletedSkills(ctx, "4.0.0", shadowed, holders)

	return nil
}
