// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package web

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apex/log"
	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
	"github.com/security-onion-solutions/securityonion-soc/model"
	"github.com/security-onion-solutions/securityonion-soc/rbac"
)

const GENERIC_ERROR_MESSAGE = "The request could not be processed."

type ContextKey string

const (
	ContextKeyRequestId         ContextKey = "ContextKeyRequestId"         // string
	ContextKeyRequestorId       ContextKey = "ContextKeyRequestorId"       // string
	ContextKeyRunAsUsername     ContextKey = "ContextKeyRunAsUsername"     // string
	ContextKeyRequestStart      ContextKey = "ContextKeyRequestStart"      // time.Time
	ContextKeyRequestCSRFExempt ContextKey = "ContextKeyRequestCSRFExempt" // bool
	ContextKeySubgridResponses  ContextKey = "ContextKeySubgridResponses"  // []*http.Response
)

// DetachContext returns a context free of the request's cancellation and
// deadline but bounded by its own timeout, carrying over the requestor
// identity, request id, and logger.
func DetachContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	detached := context.Background()
	if username, ok := ctx.Value(ContextKeyRunAsUsername).(string); ok {
		detached = context.WithValue(detached, ContextKeyRunAsUsername, username)
	}
	if requestorId, ok := ctx.Value(ContextKeyRequestorId).(string); ok {
		detached = context.WithValue(detached, ContextKeyRequestorId, requestorId)
	}
	// Downstream stores key work off the request id (e.g. the salt relay's queue filename).
	if requestId, ok := ctx.Value(ContextKeyRequestId).(string); ok {
		detached = context.WithValue(detached, ContextKeyRequestId, requestId)
	}
	return context.WithTimeout(log.NewContext(detached, log.FromContext(ctx)), timeout)
}

type HostHandler interface {
	Handle(responseWriter http.ResponseWriter, request *http.Request)
}

// RecipientFilterable represents an object that can specify targeted recipients for broadcasts.
type RecipientFilterable interface {
	GetRecipients() []string
}

type Preprocessor interface {
	PreprocessPriority() int
	Preprocess(ctx context.Context, request *http.Request) (context.Context, int, error)
}

type Host struct {
	preprocessors           []Preprocessor
	bindAddress             string
	htmlDir                 string
	idleConnectionTimeoutMs int
	httpServer              *http.Server
	running                 bool
	Version                 string
	connections             []*Connection
	lock                    sync.Mutex
	Authorizer              rbac.Authorizer
	SrvKey                  []byte
}

func NewHost(address string, htmlDir string, timeoutMs int, version string, srvKey []byte) *Host {
	host := &Host{
		preprocessors:           make([]Preprocessor, 0),
		running:                 false,
		bindAddress:             address,
		htmlDir:                 htmlDir,
		idleConnectionTimeoutMs: timeoutMs,
		Version:                 version,
		SrvKey:                  srvKey,
	}
	err := host.AddPreprocessor(NewStaticAssetPreprocessor())
	if err != nil {
		log.WithError(err).Error("Unable to add static asset preprocessor")
	}
	return host
}

func GetSourceIp(request *http.Request) string {
	ip := request.RemoteAddr
	val := request.Header.Get("x-real-ip")
	if len(val) > 0 {
		ip = val
	}
	return ip
}

func (host *Host) Register(route string, handler HostHandler) {
	http.HandleFunc(route, handler.Handle)
}

func (host *Host) RegisterRouter(route string, r *chi.Mux) {
	http.Handle(route, r)
}

func (host *Host) Stop() {
	if host.running {
		if err := host.httpServer.Shutdown(context.Background()); err != nil {
			log.WithError(err).Error("Error while shutting down HTTP server")
		}
	}
}

func (host *Host) Start() {
	log.Info("Host starting")

	host.running = true
	host.connections = make([]*Connection, 0)
	http.Handle("/", http.FileServer(http.Dir(host.htmlDir)))

	r := chi.NewMux()
	RegisterWebSocketRoutes(host, r)
	host.RegisterRouter("/ws", r)

	host.httpServer = &http.Server{Addr: host.bindAddress}
	go host.manageConnections(60000 * time.Millisecond)
	err := host.httpServer.ListenAndServe()
	if err != http.ErrServerClosed {
		log.WithError(err).Error("Unexpected fatal error in host")
	}
	host.running = false
	log.Info("Host exiting")
}

func (host *Host) IsRunning() bool {
	return host.running
}

func (host *Host) AddConnection(userId string, wsConn *websocket.Conn, ip string) *Connection {
	host.lock.Lock()
	defer host.lock.Unlock()

	conn := NewConnection(userId, wsConn, ip)
	host.connections = append(host.connections, conn)
	log.WithField("Connections", len(host.connections)).Debug("Added WebSocket connection")
	return conn
}

func (host *Host) RemoveConnection(wsConn *websocket.Conn) {
	host.lock.Lock()
	defer host.lock.Unlock()
	remaining := make([]*Connection, 0)
	for _, connection := range host.connections {
		if connection.websocket != wsConn {
			remaining = append(remaining, connection)
		}
	}
	host.connections = remaining
	log.WithField("Connections", len(host.connections)).Debug("Removed WebSocket connection")
}

func (host *Host) Broadcast(kind string, reqPermission string, obj interface{}) {
	host.lock.Lock()
	defer host.lock.Unlock()
	msg := &WebSocketMessage{
		Kind:   kind,
		Object: obj,
	}

	var recipients []string
	if rf, ok := obj.(RecipientFilterable); ok {
		recipients = rf.GetRecipients()
	}

	for _, connection := range host.connections {
		if err := host.Authorizer.CheckUserOperationAuthorized(connection.userId, "read", reqPermission); err == nil {
			if len(recipients) > 0 {
				isRecipient := false
				for _, r := range recipients {
					if r == connection.userId {
						isRecipient = true
						break
					}
				}
				if !isRecipient {
					log.WithFields(log.Fields{
						"messageKind": kind,
						"sourceIp":    connection.ip,
						"userId":      connection.userId,
					}).Debug("Skipping broadcast because user is not in recipient list")
					continue
				}
			}

			log.WithFields(log.Fields{
				"messageKind": kind,
				// "remoteAddr": connection.websocket.RemoteAddr().String(),
				"sourceIp": connection.ip,
			}).Debug("Broadcasting message to WebSocket connection")
			connection.websocket.WriteJSON(msg)
		} else {
			log.WithFields(log.Fields{
				"messageKind": kind,
				"sourceIp":    connection.ip,
			}).Debug("Skipping broadcast due to insufficient authorization")
		}
	}
}

func (host *Host) pruneConnections() {
	host.lock.Lock()
	defer host.lock.Unlock()

	activeConnections := make([]*Connection, 0)
	for _, connection := range host.connections {
		durationSinceLastPing := int(time.Since(connection.lastPingTime).Milliseconds())
		if durationSinceLastPing < host.idleConnectionTimeoutMs {
			activeConnections = append(activeConnections, connection)
		} else if connection.websocket != nil {
			connection.websocket.Close()
		}
	}

	log.WithFields(log.Fields{
		"beforeCount": len(host.connections),
		"afterCount":  len(activeConnections),
	}).Debug("Prune connections complete")

	host.connections = activeConnections
}

func (host *Host) manageConnections(sleepDuration time.Duration) {
	for host.running {
		host.pruneConnections()
		time.Sleep(sleepDuration)
	}
}

func (host *Host) AddPreprocessor(preprocessor Preprocessor) error {
	log.WithFields(log.Fields{
		"processorPriority": preprocessor.PreprocessPriority(),
		"processorType":     reflect.TypeOf(preprocessor).String(),
	}).Info("Adding new preprocessor")

	unsortedMap := make(map[int]Preprocessor)
	for _, existing := range host.preprocessors {
		unsortedMap[existing.PreprocessPriority()] = existing
	}

	if collider, ok := unsortedMap[preprocessor.PreprocessPriority()]; ok {
		return errors.New("Preprocessor with priority " + strconv.Itoa(collider.PreprocessPriority()) + " already exists; preprocessors cannot share identical priorities")
	}
	unsortedMap[preprocessor.PreprocessPriority()] = preprocessor

	sortedList := make([]Preprocessor, 0, len(unsortedMap))

	priorities := make([]int, 0, len(unsortedMap))
	for priority := range unsortedMap {
		priorities = append(priorities, priority)
	}

	sort.Ints(priorities)

	for _, priority := range priorities {
		preprocessor := unsortedMap[priority]
		log.WithFields(log.Fields{
			"processorPriority": preprocessor.PreprocessPriority(),
			"processorType":     reflect.TypeOf(preprocessor).String(),
		}).Debug("Prioritized preprocessor")
		sortedList = append(sortedList, preprocessor)
	}

	host.preprocessors = sortedList
	return nil
}

/**
 * Returns a copy of the list of preprocessors, in their current priority order,
 * where the first preprocessor at index 0 is processed first.
 */
func (host *Host) Preprocessors() []Preprocessor {
	procs := make([]Preprocessor, len(host.preprocessors))
	copy(procs, host.preprocessors)
	return procs
}

func (host *Host) Preprocess(ctx context.Context, req *http.Request) (context.Context, int, error) {
	var statusCode int
	var err error

	for _, preprocessor := range host.preprocessors {
		log.WithFields(log.Fields{
			"processorPriority": preprocessor.PreprocessPriority(),
			"processorType":     reflect.TypeOf(preprocessor).String(),
		}).Debug("Preprocessing request")
		pCtx, pStatusCode, pErr := preprocessor.Preprocess(ctx, req)
		if pErr == nil {
			log.WithFields(log.Fields{
				"processorPriority": preprocessor.PreprocessPriority(),
				"processorType":     reflect.TypeOf(preprocessor).String(),
			}).Debug("Preprocessor succeeded request")
			return pCtx, 0, nil
		}
		statusCode = pStatusCode
		err = pErr
	}

	return ctx, statusCode, err
}

// ConvertErrorToSafeString returns only the leading ERROR_ code, so no server detail after it
// reaches the caller; a permission error becomes ERROR_PERMISSION_DENIED and any other error the
// generic message.
func ConvertErrorToSafeString(err error) string {
	var unauthorizedError *model.Unauthorized
	if errors.As(err, &unauthorizedError) {
		return "ERROR_PERMISSION_DENIED"
	}

	msg := err.Error()
	if !strings.HasPrefix(msg, "ERROR_") {
		return GENERIC_ERROR_MESSAGE
	}

	end := strings.IndexFunc(msg, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
	})
	if end != -1 {
		msg = msg[:end]
	}

	return msg
}
