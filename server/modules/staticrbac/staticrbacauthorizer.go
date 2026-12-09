// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package staticrbac

import (
	"bufio"
	"context"
	"crypto/md5"
	"errors"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apex/log"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/server"
	"github.com/security-onion-solutions/securityonion-soc/web"
)

type StaticRbacAuthorizer struct {
	server           *server.Server
	roleFiles        []string
	userFiles        []string
	scanIntervalMs   int
	roleMap          map[string][]string
	userMap          map[string][]string
	mutex            sync.Mutex
	running          bool
	previousRoleHash [16]byte
	previousUserHash [16]byte
	timer            *time.Timer
	defaultRole      string
}

func NewStaticRbacAuthorizer(srv *server.Server) *StaticRbacAuthorizer {
	return &StaticRbacAuthorizer{
		server: srv,
	}
}

func (impl *StaticRbacAuthorizer) Init(userFiles []string, roleFiles []string, scanIntervalMs int, defaultRole string) error {
	impl.roleFiles = roleFiles
	impl.userFiles = userFiles

	if scanIntervalMs == 0 {
		return errors.New("scanIntervalMs must be a positive integer")
	}
	impl.scanIntervalMs = scanIntervalMs
	impl.defaultRole = defaultRole

	impl.Reload()

	return nil
}

func (impl *StaticRbacAuthorizer) StartScanningFiles() {
	impl.running = true
	go impl.scanLoop()
}

func (impl *StaticRbacAuthorizer) StopScanningFiles() {
	impl.running = false
	impl.timer.Stop()
}

func (impl *StaticRbacAuthorizer) identifyUser(user *model.User) string {
	return user.Id
}

func (impl *StaticRbacAuthorizer) GetAssignments(ctx context.Context) (map[string][]string, error) {
	logger := log.FromContext(ctx)

	userMap := make(map[string][]string)

	if err := impl.CheckContextOperationAuthorized(ctx, "read", "roles"); err != nil {
		// User is not allowed to access the entire role map, so only show their top-level roles

		if userIdentifier, ok := ctx.Value(web.ContextKeyRequestorId).(string); ok {
			impl.mutex.Lock()
			defer impl.mutex.Unlock()

			roles, ok := impl.userMap[userIdentifier]
			if ok {
				newRoles := make([]string, len(roles))
				copy(newRoles, roles)
				userMap[userIdentifier] = newRoles
			}
			logger.WithFields(log.Fields{
				"user":      userIdentifier,
				"roles":     roles,
				"requestId": ctx.Value(web.ContextKeyRequestId),
			}).Debug("User does not have access to read all roles; limiting role map to self")
		}
	} else {
		impl.mutex.Lock()
		defer impl.mutex.Unlock()

		for user, roles := range impl.userMap {
			newRoles := make([]string, len(roles))
			copy(newRoles, roles)
			userMap[user] = newRoles
		}
	}

	return userMap, nil
}

func (impl *StaticRbacAuthorizer) GetPermissions(ctx context.Context) map[string][]string {
	perm_map := make(map[string]bool)
	final_map := make(map[string][]string)
	if err := impl.CheckContextOperationAuthorized(ctx, "read", "permissions"); err == nil {
		for _, perms := range impl.roleMap {
			for _, perm := range perms {
				if _, exists := perm_map[perm]; !exists && strings.Contains(perm, "/") {
					pairs := strings.Split(perm, "/")
					resource := pairs[0]
					privilege := pairs[1]
					if _, exists := final_map[resource]; !exists {
						final_map[resource] = make([]string, 0)
					}
					final_map[resource] = append(final_map[resource], privilege)
					sort.Strings(final_map[resource])
					perm_map[perm] = true
				}
			}
		}
	}
	return final_map
}

func (impl *StaticRbacAuthorizer) GetRoles(ctx context.Context) []string {
	roles := make([]string, 0)
	tmp_roles := make([]string, 0)
	perm_map := make(map[string]bool)
	if err := impl.CheckContextOperationAuthorized(ctx, "read", "roles"); err == nil {
		for role, perms := range impl.roleMap {
			tmp_roles = append(tmp_roles, role)
			for _, perm := range perms {
				perm_map[perm] = true
			}
		}
		for _, role := range tmp_roles {
			if _, ok := perm_map[role]; !ok {
				roles = append(roles, role)
			}
		}
		sort.Strings(roles)
	}
	return roles
}

func (impl *StaticRbacAuthorizer) EnsureDefaultRoleForUser(ctx context.Context) error {
	logger := log.FromContext(ctx)

	requestingUserId, ok := ctx.Value(web.ContextKeyRequestorId).(string)
	if !ok {
		return errors.New("requestingUserId not found in context")
	}

	// If the user is an API client, do not auto-assign a default role
	if model.IsClient(requestingUserId) {
		return nil
	}

	userMap, _ := impl.GetAssignments(ctx)
	if _, ok := userMap[requestingUserId]; ok {
		// User has had roles mapped previously, so do nothing
		return nil
	}

	logger.WithFields(log.Fields{
		"authId": requestingUserId,
		"role":   impl.defaultRole,
	}).Info("No roles found for user, auto-assigning default role")

	// Add the default role to the saltstore. Bypass auth check since it's the system adding
	// the default role.
	err := impl.server.AdminUserstore.AddRole(ctx, requestingUserId, impl.defaultRole, true)
	if err != nil {
		logger.WithFields(log.Fields{
			"authId": requestingUserId,
			"role":   impl.defaultRole,
		}).WithError(err).Error("Failed to add default role to saltstore")
		return err
	}

	return nil
}

func (impl *StaticRbacAuthorizer) GetRolesForAuthId(ctx context.Context, id string) (error, []string) {
	logger := log.FromContext(ctx)

	// Use the returned roles instead of the struct roles so that they are filtered for access permissions
	userMap, _ := impl.GetAssignments(ctx)
	var returnedRoles []string

	if roles, ok := userMap[id]; ok {
		returnedRoles = roles
		logger.WithFields(log.Fields{
			"authId": id,
			"roles":  returnedRoles,
		}).Debug("Populated roles for ID")
	} else {
		logger.WithField("authId", id).Debug("No roles found")
	}
	sort.Strings(returnedRoles)
	return nil, returnedRoles
}

func (impl *StaticRbacAuthorizer) GetRequestorPermissions(ctx context.Context) []string {
	permissions := make([]string, 0)

	requestorId, ok := ctx.Value(web.ContextKeyRequestorId).(string)
	if !ok {
		return permissions
	}

	impl.mutex.Lock()
	defer impl.mutex.Unlock()

	// Custom role files can nest roles in a cycle, so track visited entries.
	visited := make(map[string]bool)
	stack := slices.Clone(impl.userMap[requestorId])
	for len(stack) > 0 {
		entry := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[entry] {
			continue
		}
		visited[entry] = true

		if strings.Contains(entry, "/") {
			permissions = append(permissions, entry)
		}
		stack = append(stack, impl.roleMap[entry]...)
	}

	sort.Strings(permissions)
	return permissions
}

func (impl *StaticRbacAuthorizer) UpdateRoleMap(newRoleMap map[string][]string) {
	impl.mutex.Lock()
	defer impl.mutex.Unlock()

	impl.roleMap = newRoleMap
}

func (impl *StaticRbacAuthorizer) UpdateUserMap(newUserMap map[string][]string) {
	impl.mutex.Lock()
	defer impl.mutex.Unlock()

	impl.userMap = newUserMap
}

func (impl *StaticRbacAuthorizer) AddRoleToUser(user *model.User, role string) {
	impl.mutex.Lock()
	defer impl.mutex.Unlock()

	impl.adjustMap(impl.userMap, impl.identifyUser(user), role, "+")
}

func (impl *StaticRbacAuthorizer) RemoveRoleFromUser(user *model.User, role string) {
	impl.mutex.Lock()
	defer impl.mutex.Unlock()

	impl.adjustMap(impl.userMap, impl.identifyUser(user), role, "-")
}

func (impl *StaticRbacAuthorizer) adjustMap(mp map[string][]string, subject string, permission string, operation string) {
	perms := mp[subject]
	if perms == nil {
		perms = make([]string, 0)
	}
	existsAtIdx := -1
	for idx, value := range perms {
		if value == permission {
			existsAtIdx = idx
			break
		}
	}

	if existsAtIdx == -1 && operation == "+" {
		perms = append(perms, permission)
		sort.Strings(perms)
	} else if existsAtIdx != -1 && operation == "-" {
		for idx, value := range perms {
			if value == permission {
				perms = append(perms[:idx], perms[idx+1:]...)
				break
			}
		}
	}
	mp[subject] = perms
}

func (impl *StaticRbacAuthorizer) CheckContextOperationAuthorized(ctx context.Context, operation string, target string) (err error) {
	logger := log.FromContext(ctx)

	if userId, ok := ctx.Value(web.ContextKeyRequestorId).(string); ok {
		err = impl.CheckUserOperationAuthorized(userId, operation, target)
	} else {
		logger.WithFields(log.Fields{
			"requestId": ctx.Value(web.ContextKeyRequestId),
			"operation": operation,
			"target":    target,
		}).Debug("Authorization user not found in context")
		err = model.NewUnauthorized("", operation, target)
	}

	return err
}

func (impl *StaticRbacAuthorizer) CheckUserOperationAuthorized(userIdentifier string, operation string, target string) (err error) {
	permission := target + "/" + operation

	impl.mutex.Lock()
	defer impl.mutex.Unlock()

	authorized := false
	var primaryRoles []string
	var ok bool
	if primaryRoles, ok = impl.userMap[userIdentifier]; ok {
		for _, role := range primaryRoles {
			if impl.isAuthorized(role, permission) {
				authorized = true
				break
			}
		}
	}

	log.WithFields(log.Fields{
		"user":         userIdentifier,
		"permission":   permission,
		"primaryRoles": primaryRoles,
		"authorized":   authorized,
	}).Debug("Evaluated authorization for requestor")

	if !authorized {
		err = model.NewUnauthorized(userIdentifier, operation, target)
	}

	return err
}

func (impl *StaticRbacAuthorizer) isAuthorized(subject string, requestedPermission string) bool {
	if subject == requestedPermission {
		return true
	}

	if permissions, ok := impl.roleMap[subject]; ok {
		for _, allowedPermission := range permissions {
			if impl.isAuthorized(allowedPermission, requestedPermission) {
				return true
			}
		}
	}

	return false
}

func (impl *StaticRbacAuthorizer) Reload() {
	impl.scanNow()
}

func (impl *StaticRbacAuthorizer) scanLoop() {
	log.WithField("scanIntervalMs", impl.scanIntervalMs).Info("Starting periodic role file scanner")
	for impl.running {
		impl.scanNow()
		impl.timer = time.NewTimer(time.Millisecond * time.Duration(impl.scanIntervalMs))

		<-impl.timer.C
	}
	log.Info("Stopped scanning role files")
}

func (impl *StaticRbacAuthorizer) scanNow() {
	log.Debug("Scanning role files for updates")
	newMap, hash := impl.scanFiles(impl.roleFiles)
	if hash != impl.previousRoleHash {
		log.WithField("roleMap", newMap).Info("Role files have changed; updating roles")
		impl.UpdateRoleMap(newMap)
		impl.previousRoleHash = hash
	}

	log.Debug("Scanning user files for updates")
	newMap, hash = impl.scanFiles(impl.userFiles)
	if hash != impl.previousUserHash {
		log.WithField("userMap", newMap).Info("User files have changed; updating users")
		impl.UpdateUserMap(newMap)

		// Ensure agent user/role exists
		impl.AddRoleToUser(impl.server.Agent, "agent")
		impl.AddRoleToUser(impl.server.System, "superuser")

		impl.previousUserHash = hash
	}
}

func (impl *StaticRbacAuthorizer) scanFiles(files []string) (map[string][]string, [16]byte) {
	newMap := make(map[string][]string)
	hashText := ""
	for lineNum, path := range files {
		file, err := os.Open(path)
		if err != nil {
			log.WithError(err).WithField("path", path).Error("Unable to open file")
		} else {
			defer file.Close()

			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				line := scanner.Text()
				hashText = hashText + line
				impl.parseLine(newMap, line, path, lineNum)
			}
		}
	}

	hash := md5.Sum([]byte(hashText))
	return newMap, hash
}

func (impl *StaticRbacAuthorizer) parseLine(mp map[string][]string, line string, path string, lineNum int) {
	line = strings.ReplaceAll(line, ",", " ") // Allow comma delimiting
	line = strings.ReplaceAll(line, ";", " ") // Allow semi-colon delimiting
	line = strings.TrimSpace(line)

	if len(line) > 0 && !strings.HasPrefix(line, "#") {
		pieces := strings.Split(line, ":")
		if len(pieces) < 2 || len(pieces) > 3 {
			log.WithFields(log.Fields{
				"lineNumber": lineNum + 1,
				"filepath":   path,
			}).Warn("Invalid mapping found while parsing file")
		} else {
			permission := strings.TrimSpace(pieces[0])
			roles := strings.Split(pieces[1], " ")
			operation := "+"
			if len(pieces) > 2 {
				operation = pieces[2]
			}

			for _, role := range roles {
				role = strings.TrimSpace(role)
				if len(role) > 0 {
					impl.adjustMap(mp, role, permission, operation)
				}
			}
		}
	}
}
