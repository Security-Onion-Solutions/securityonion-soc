// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/security-onion-solutions/securityonion-soc/config"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/rbac"
	"github.com/security-onion-solutions/securityonion-soc/web"
)

type FakeUserstore struct {
	users []*model.User
}

func (impl *FakeUserstore) GetUsers(ctx context.Context) ([]*model.User, error) {
	return impl.users, nil
}

func (impl *FakeUserstore) GetUserById(ctx context.Context, id string) (*model.User, error) {
	for _, user := range impl.users {
		if user.Id == id {
			return user, nil
		}
	}
	return nil, errors.New("not found")
}

func (impl *FakeUserstore) ValidateSession(ctx context.Context, req *http.Request) (*http.Response, error) {
	return nil, nil
}

type FakeRolestore struct {
	roleMap     map[string][]string
	permissions map[string][]string
}

func (impl *FakeRolestore) Reload() {
}

func (impl *FakeRolestore) GetAssignments(ctx context.Context) (map[string][]string, error) {
	return impl.roleMap, nil
}

func (impl *FakeRolestore) GetRolesForAuthId(ctx context.Context, id string) (error, []string) {
	return nil, impl.roleMap[id]
}

func (impl *FakeRolestore) GetRequestorPermissions(ctx context.Context) []string {
	requestorId, _ := ctx.Value(web.ContextKeyRequestorId).(string)
	if permissions, ok := impl.permissions[requestorId]; ok {
		return permissions
	}
	return []string{}
}

func (impl *FakeRolestore) GetRoles(ctx context.Context) []string {
	roles := make([]string, 0, 0)
	for role := range impl.roleMap {
		roles = append(roles, role)
	}
	return roles
}

func (impl *FakeRolestore) EnsureDefaultRoleForUser(ctx context.Context) error {
	return nil
}

func (impl *FakeRolestore) GetPermissions(ctx context.Context) map[string][]string {
	perm_map := make(map[string]bool)
	final_map := make(map[string][]string)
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
				perm_map[perm] = true
			}
		}
	}
	return final_map
}

type FakeDatastore struct {
	nodes             []*model.Node
	jobs              []*model.Job
	packets           []*model.Packet
	HasErrors         bool
	GetPacketsErr     error
	LastJobId         int
	LastOffset        int
	LastCount         int
	LastUnwrap        bool
	LastExcludeErrors bool
	JobStreamReader   io.ReadCloser
	JobStreamFilename string
	JobStreamLength   int64
	JobStreamMimeType string
	JobStreamErr      error
	JobMap            map[int]*model.Job
	GetJobResult      *model.Job
	CreateJobResult   *model.Job
	AddJobErr         error
	UpdateJobErr      error
	DeleteJobErr      error
	LastUpdatedJob    *model.Job
	LastAddedJob      *model.Job
	LastDeletedJobId  int
}

func NewFakeDatastore() *FakeDatastore {
	nodes := make([]*model.Node, 0)
	nodes = append(nodes, &model.Node{})
	nodes = append(nodes, &model.Node{Status: model.NodeStatusRestart})
	nodes = append(nodes, &model.Node{NonCriticalNode: false})

	jobs := make([]*model.Job, 0)
	jobs = append(jobs, &model.Job{})
	jobs = append(jobs, &model.Job{})
	jobs = append(jobs, &model.Job{})

	packets := make([]*model.Packet, 0)
	packets = append(packets, &model.Packet{})
	packets = append(packets, &model.Packet{})
	packets = append(packets, &model.Packet{})

	return &FakeDatastore{
		nodes:   nodes,
		jobs:    jobs,
		packets: packets,
	}
}

func (impl *FakeDatastore) CreateNode(ctx context.Context, id string) *model.Node {
	return nil
}

func (impl *FakeDatastore) GetNodes(ctx context.Context) []*model.Node {
	return impl.nodes
}

func (impl *FakeDatastore) AddNode(ctx context.Context, node *model.Node) error {
	return nil
}

func (impl *FakeDatastore) UpdateNode(ctx context.Context, newNode *model.Node) (*model.Node, error) {
	return nil, nil
}

func (impl *FakeDatastore) GetNextJob(ctx context.Context, nodeId string) *model.Job {
	return nil
}

func (impl *FakeDatastore) CreateJob(ctx context.Context) *model.Job {
	if impl.CreateJobResult != nil {
		return impl.CreateJobResult
	}
	return model.NewJob()
}

func (impl *FakeDatastore) GetJob(ctx context.Context, jobId int) *model.Job {
	if impl.JobMap != nil {
		return impl.JobMap[jobId]
	}
	if impl.GetJobResult != nil {
		return impl.GetJobResult
	}
	return nil
}

func (impl *FakeDatastore) GetJobs(ctx context.Context, kind string, parameters map[string]interface{}) []*model.Job {
	return impl.jobs
}

func (impl *FakeDatastore) AddJob(ctx context.Context, job *model.Job) error {
	impl.LastAddedJob = job
	return impl.AddJobErr
}

func (impl *FakeDatastore) AddPivotJob(ctx context.Context, job *model.Job) error {
	return nil
}

func (impl *FakeDatastore) UpdateJob(ctx context.Context, job *model.Job) error {
	impl.LastUpdatedJob = job
	return impl.UpdateJobErr
}

func (impl *FakeDatastore) DeleteJob(ctx context.Context, jobId int) (*model.Job, error) {
	impl.LastDeletedJobId = jobId
	if impl.DeleteJobErr != nil {
		return nil, impl.DeleteJobErr
	}
	if impl.JobMap != nil {
		return impl.JobMap[jobId], nil
	}
	return &model.Job{Id: jobId}, nil
}

func (impl *FakeDatastore) GetPackets(ctx context.Context, jobId int, offset int, count int, unwrap bool, excludeErrors bool) ([]*model.Packet, bool, error) {
	impl.LastJobId = jobId
	impl.LastOffset = offset
	impl.LastCount = count
	impl.LastUnwrap = unwrap
	impl.LastExcludeErrors = excludeErrors
	return impl.packets, impl.HasErrors, impl.GetPacketsErr
}

func (impl *FakeDatastore) SaveJobStream(ctx context.Context, jobId int, reader io.ReadCloser) error {
	return nil
}

func (impl *FakeDatastore) GetJobStream(ctx context.Context, jobId int, unwrap bool) (io.ReadCloser, string, int64, string, error) {
	if impl.JobStreamErr != nil || impl.JobStreamReader != nil {
		return impl.JobStreamReader, impl.JobStreamFilename, impl.JobStreamLength, impl.JobStreamMimeType, impl.JobStreamErr
	}
	return nil, "", 0, "", nil
}

type FakeMetrics struct {
}

func NewFakeMetrics() *FakeMetrics {
	return &FakeMetrics{}
}

func (impl *FakeMetrics) GetGridEps(ctx context.Context) int {
	return 12
}

func (impl *FakeMetrics) UpdateNodeMetrics(ctx context.Context, node *model.Node) bool {
	node.HistoricalMetricsEnabled = true
	return false
}

func (impl *FakeMetrics) GetTimeSeriesMetrics(ctx context.Context, nodeId, container string, metricType string, startTime, endTime time.Time) (map[string][]model.MetricSample, error) {
	return nil, nil
}

func NewFakeServer(authorized bool, roleMap map[string][]string) *Server {
	cfg := &config.ServerConfig{}
	srv := NewServer(cfg, "")
	srv.Authorizer = &rbac.FakeAuthorizer{
		Authorized: authorized,
	}
	srv.Rolestore = &FakeRolestore{
		roleMap: roleMap,
	}

	users := make([]*model.User, 0)
	users = append(users, &model.User{
		Id:    "user-id-1",
		Email: "user1@somewhere.invalid",
	})
	users = append(users, &model.User{
		Id:    "user-id-2",
		Email: "user2@somewhere.invalid",
	})
	srv.Userstore = &FakeUserstore{
		users: users,
	}

	srv.Datastore = NewFakeDatastore()
	srv.Metrics = NewFakeMetrics()
	srv.Notifier = NewFakeNotifier()

	return srv
}

func NewFakeAuthorizedServer(roleMap map[string][]string) *Server {
	return NewFakeServer(true, roleMap)
}

func NewFakeUnauthorizedServer() *Server {
	return NewFakeServer(false, make(map[string][]string))
}
