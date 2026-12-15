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

// Settings is the stored assistant configuration a migration reads and rewrites. Each
// update must re-read its setting under the owner's write lock before applying mutate.
type Settings interface {
	ReadSkills(ctx context.Context) ([]model.StoredSkill, error)
	ReadAgents(ctx context.Context) ([]model.StoredAgent, error)
	UpdateSkills(ctx context.Context, mutate func([]model.StoredSkill) []model.StoredSkill) error
	UpdateAgents(ctx context.Context, mutate func([]model.StoredAgent) []model.StoredAgent) error
}

type release struct {
	version string
	migrate func(context.Context, Settings) error
	// Skills unmigrated data could grant, so the caller keeps them disabled while it fails.
	held []string
}

// In version order.
var releases = []release{
	{"3.5.0", migrateTo350, skillsAddedIn350},
	{"4.0.0", migrateTo400, skillsAddedIn400},
}

// A stored entry without the system flag under a name a release made built-in is a custom skill
// saved before that release.
func isShadowedCustomSkill(s model.StoredSkill, builtIn []string) bool {
	return !s.IsSystem && slices.Contains(builtIn, s.Name)
}

// findShadowedSkills returns the shadowed custom skills, their names, and the agents granting each.
func findShadowedSkills(skills []model.StoredSkill, agents []model.StoredAgent, builtIn []string) ([]model.StoredSkill, []string, map[string][]string) {
	shadowed := slices.DeleteFunc(slices.Clone(skills), func(s model.StoredSkill) bool { return !isShadowedCustomSkill(s, builtIn) })
	names := []string{}
	holders := map[string][]string{}
	for _, s := range shadowed {
		names = append(names, s.Name)
		for _, a := range agents {
			if slices.Contains(a.AllowedSkills, s.Name) {
				holders[s.Name] = append(holders[s.Name], a.Name)
			}
		}
	}

	return shadowed, names, holders
}

func withoutGrants(agents []model.StoredAgent, names []string) []model.StoredAgent {
	for i := range agents {
		agents[i].AllowedSkills = slices.DeleteFunc(agents[i].AllowedSkills, func(granted string) bool { return slices.Contains(names, granted) })
	}
	return agents
}

func logDeletedSkills(ctx context.Context, version string, shadowed []model.StoredSkill, holders map[string][]string) {
	for _, s := range shadowed {
		log.FromContext(ctx).WithFields(log.Fields{
			"migrationVersion":          version,
			"deletedSkillName":          s.Name,
			"deletedSkillTools":         s.Tools,
			"deletedSkillPersonaLength": len(s.Persona),
			"deletedSkillEnabled":       s.Enabled == nil || *s.Enabled,
			"deletedSkillAgentNames":    holders[s.Name],
		}).Error("deleted a custom skill saved under what is now a built-in skill name, and removed it from agents; recreate it under another name")
	}
}

// Run halts at the first failure, so no migration runs on data an earlier one hasn't finished.
// It runs at every start, so each migration must write nothing once its data is migrated.
// On failure it returns the skills held by that release and every later one, since none ran.
func Run(ctx context.Context, settings Settings) ([]string, error) {
	for i, r := range releases {
		if err := r.run(ctx, settings); err != nil {
			var held []string
			for _, unrun := range releases[i:] {
				held = append(held, unrun.held...)
			}
			return held, fmt.Errorf("migrating to %s: %w", r.version, err)
		}
	}

	return nil, nil
}

// A panic fails the migration like any other unexpected error.
func (r release) run(ctx context.Context, settings Settings) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("migration panicked: %v", p)
		}
	}()

	return r.migrate(ctx, settings)
}
