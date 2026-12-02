// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package rbac

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAllPermissions(tester *testing.T) {
	permissions := AllPermissions()

	assert.Contains(tester, permissions, "config/write")
	assert.Contains(tester, permissions, "memory/write_global")
	assert.Contains(tester, permissions, "assistant/read")
	assert.NotContains(tester, permissions, "superuser")
	assert.NotContains(tester, permissions, "config-admin")
	for _, permission := range permissions {
		assert.True(tester, strings.Contains(permission, "/"), "permission=%s", permission)
		assert.False(tester, strings.Contains(permission, " "), "permission=%s", permission)
	}
	assert.True(tester, slices.IsSorted(permissions))
	assert.Equal(tester, slices.Compact(slices.Clone(permissions)), permissions)
}

func TestAllPermissions_ReturnsNewSlice(tester *testing.T) {
	first := AllPermissions()
	expected := slices.Clone(first)
	first[0] = "changed/value"

	assert.Equal(tester, expected, AllPermissions())
}
