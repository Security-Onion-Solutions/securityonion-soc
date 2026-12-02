// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package rbac

import (
	_ "embed"
	"slices"
	"strings"
)

// Embedded because developer mode runs without the staticrbac module, so no config names this file's path.
//
//go:embed permissions
var permissionsFile string

// Returns every permission (target/operation) defined in the shipped permissions file, sorted.
func AllPermissions() []string {
	permissions := make([]string, 0)
	for _, line := range strings.Split(permissionsFile, "\n") {
		line = strings.TrimSpace(line)
		if len(line) == 0 || strings.HasPrefix(line, "#") {
			continue
		}

		permission, _, _ := strings.Cut(line, ":")
		permission = strings.TrimSpace(permission)
		if strings.Contains(permission, "/") {
			permissions = append(permissions, permission)
		}
	}

	slices.Sort(permissions)
	return slices.Compact(permissions)
}
