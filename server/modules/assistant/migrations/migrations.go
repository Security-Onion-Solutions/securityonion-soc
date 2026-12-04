// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package migrations

import (
	"context"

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
}

// In version order.
var releases = []release{
	{"3.5.0", migrateTo350},
}

// Run halts at the first failure, so no migration runs on data an earlier one hasn't finished.
// It runs at every start, so each migration must write nothing once its data is migrated.
func Run(ctx context.Context, settings Settings) {
	for _, r := range releases {
		if err := r.migrate(ctx, settings); err != nil {
			log.FromContext(ctx).WithError(err).WithField("migrationVersion", r.version).Error("unable to apply assistant migration, halting migrations; retrying at the next start")
			return
		}
	}
}
