// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package migrations

import (
	"context"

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

// Run applies each release's migration in order. It runs at every start, so each one must
// write nothing once its data is migrated.
func Run(ctx context.Context, settings Settings) {
	migrateTo350(ctx, settings)
}
