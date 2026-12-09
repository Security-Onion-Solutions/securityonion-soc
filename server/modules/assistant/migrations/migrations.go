// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package migrations

import (
	"context"
	"fmt"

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
