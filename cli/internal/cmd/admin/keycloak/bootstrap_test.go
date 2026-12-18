// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeKeycloak is an in-memory mock of the subset of the Keycloak
// admin REST API the bootstrap verb exercises. It is intentionally
// loose: it stores resources in maps, never validates the body
// against the real ClientRepresentation / UserRepresentation schemas,
// and returns the canonical 201/204/200 status codes the production
// code branches on. Replaying the same request twice mirrors the
// production behaviour (clients survive across requests; second
// create on the same clientId returns 409).
//
// The mock's goal is to verify the orchestrator's *interaction shape*
// (which endpoints get called, in what order, with what body shape)
// not to provide a real Keycloak. Real-realm verification belongs in
// the CI integration suite (testcontainers Keycloak), tracked
// separately.
type fakeKeycloak struct {
	mu sync.Mutex

	// Generates Keycloak-style UUIDs (incrementing for test
	// determinism).
	nextID int

	clients        map[string]*clientRep          // keyed by UUID
	mappers        map[string][]protocolMapperRep // keyed by client UUID
	defaultScopes  map[string][]string            // client UUID -> scope ID list
	optionalScopes map[string][]string            // client UUID -> scope ID list
	realmScopes    []scopeRep                     // realm-level client-scopes
	createdScopes  []clientScopeRep               // bodies of POST /client-scopes
	groups         map[string]*groupRep           // keyed by UUID
	users          map[string]*userRep            // keyed by UUID
	userGroups     map[string][]string            // user UUID -> group UUIDs
	passwords      map[string]string              // user UUID -> last reset password
	flows          map[string]*fakeFlow           // login flows, keyed by alias
	stepConfigs    map[string]map[string]any      // step settings, keyed by config id
	realm          map[string]any                 // the realm representation
	noProviders    []string                       // steps this Keycloak does not have

	// Counts requests per (method, path-template) so tests can assert
	// idempotency: a re-run must not increment "POST /clients".
	calls map[string]int

	// flowCalls counts the requests to the login flow API. The request
	// number failFlowCallAt (1-based; 0 = never) answers HTTP 500 once:
	// a run that stops half-way through the flow setup.
	flowCalls      int
	failFlowCallAt int
}

func newFakeKeycloak() *fakeKeycloak {
	fake := &fakeKeycloak{
		clients:        map[string]*clientRep{},
		mappers:        map[string][]protocolMapperRep{},
		defaultScopes:  map[string][]string{},
		optionalScopes: map[string][]string{},
		realmScopes: []scopeRep{
			{ID: "scope-basic", Name: "basic"},
			{ID: "scope-roles", Name: "roles"},
			{ID: "scope-web-origins", Name: "web-origins"},
			{ID: "scope-acr", Name: "acr"},
			{ID: "scope-profile", Name: "profile"},
			// Realm-built-in: Keycloak provisions `offline_access` at
			// realm-create time. The MCP bootstrap depends on its
			// presence to attach as an optional scope (RDC Wall W7 /
			// #912).
			{ID: "scope-offline-access", Name: "offline_access"},
		},
		groups:      map[string]*groupRep{},
		users:       map[string]*userRep{},
		userGroups:  map[string][]string{},
		passwords:   map[string]string{},
		flows:       map[string]*fakeFlow{},
		stepConfigs: map[string]map[string]any{},
		realm: map[string]any{
			"realm": "r", "attributes": map[string]any{"frontendUrl": ""},
			passkeyUVPolicy: "required",
		},
		calls: map[string]int{},
	}
	// Keycloak always has the built-in browser flow.
	seedDefaultLogin(fake)
	return fake
}

// fakeFlow is one login flow of the fake realm with its steps.
type fakeFlow struct {
	ID       string
	TopLevel bool
	Steps    []*fakeFlowStep
}

type fakeFlowStep struct {
	ID          string
	Provider    string
	Subflow     string
	Requirement string
	Config      string // id of the step's settings; "" when it has none
}

// flowSteps lists a flow's steps the way Keycloak does: the steps of a
// sub-flow follow the sub-flow.
func (f *fakeKeycloak) flowSteps(alias string, level int) []map[string]any {
	var out []map[string]any
	for _, s := range f.flows[alias].Steps {
		if s.Subflow != "" {
			out = append(out, map[string]any{
				"id": s.ID, "displayName": s.Subflow, "authenticationFlow": true,
				"requirement": s.Requirement, "level": level,
			})
			out = append(out, f.flowSteps(s.Subflow, level+1)...)
			continue
		}
		row := map[string]any{
			"id": s.ID, "displayName": "display of " + s.Provider, "providerId": s.Provider,
			"authenticationFlow": false, "requirement": s.Requirement, "level": level,
		}
		if s.Config != "" {
			row["authenticationConfig"] = s.Config
		}
		out = append(out, row)
	}
	return out
}

// handleStepConfigs serves the settings of flow steps; false when sub
// is not such a path.
func (f *fakeKeycloak) handleStepConfigs(w http.ResponseWriter, r *http.Request, sub string) bool {
	if sub == "authentication/authenticator-providers" && r.Method == http.MethodGet {
		var list []map[string]string
		for _, s := range touchFlowSteps() {
			if s.Provider != "" && !slices.Contains(f.noProviders, s.Provider) {
				list = append(list, map[string]string{"id": s.Provider})
			}
		}
		writeJSON(w, http.StatusOK, list)
		return true
	}
	if id, ok := strings.CutPrefix(sub, "authentication/config/"); ok {
		config, found := f.stepConfigs[id]
		switch {
		case !found:
			http.NotFound(w, r)
		case r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, config)
		case r.Method == http.MethodPut:
			f.calls["PUT /authentication/config/{id}"]++
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return true
			}
			f.stepConfigs[id] = body
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete:
			f.calls["DELETE /authentication/config/{id}"]++
			delete(f.stepConfigs, id)
			for _, flow := range f.flows {
				for _, s := range flow.Steps {
					if s.Config == id {
						s.Config = ""
					}
				}
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
		return true
	}
	rest, ok := strings.CutPrefix(sub, "authentication/executions/")
	stepID, ok2 := strings.CutSuffix(rest, "/config")
	if !ok || !ok2 || r.Method != http.MethodPost {
		return false
	}
	f.calls["POST /authentication/executions/{id}/config"]++
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	for _, fl := range f.flows {
		for _, s := range fl.Steps {
			if s.ID == stepID {
				id := f.mintID()
				body["id"] = id
				f.stepConfigs[id] = body
				s.Config = id
				w.WriteHeader(http.StatusCreated)
				return true
			}
		}
	}
	http.Error(w, "Illegal execution", http.StatusNotFound)
	return true
}

// handleRealm serves GET and PUT of the realm itself.
func (f *fakeKeycloak) handleRealm(w http.ResponseWriter, r *http.Request) {
	f.calls[r.Method+" /realm"]++
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, f.realm)
	case http.MethodPut:
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Keycloak changes the fields of the body and keeps the others.
		maps.Copy(f.realm, body)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// realmAttr returns one attribute of the fake realm.
func (f *fakeKeycloak) realmAttr(key string) (string, bool) {
	attributes, _ := f.realm["attributes"].(map[string]any)
	value, ok := attributes[key].(string)
	return value, ok
}

// setRealmAttr sets one attribute of the fake realm.
func (f *fakeKeycloak) setRealmAttr(key, value string) {
	attributes, _ := f.realm["attributes"].(map[string]any)
	if attributes == nil {
		attributes = map[string]any{}
		f.realm["attributes"] = attributes
	}
	attributes[key] = value
}

// setStepSettings stores the settings of a step under id.
func (f *fakeKeycloak) setStepSettings(id string, settings map[string]string) {
	config := map[string]any{}
	for k, v := range settings {
		config[k] = v
	}
	f.stepConfigs[id] = map[string]any{"id": id, "config": config}
}

// stepSettings returns the settings stored under id; nil when there are none.
func (f *fakeKeycloak) stepSettings(id string) map[string]string {
	config, ok := f.stepConfigs[id]["config"].(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]string{}
	for k, v := range config {
		out[k] = fmt.Sprint(v)
	}
	return out
}

// handleFlows serves the login flow endpoints; false when sub is not one.
func (f *fakeKeycloak) handleFlows(w http.ResponseWriter, r *http.Request, sub string) bool {
	const prefix = "authentication/flows"
	if !strings.HasPrefix(sub, prefix) {
		return false
	}
	f.calls[r.Method+" /authentication/flows..."]++
	f.flowCalls++
	if f.flowCalls == f.failFlowCallAt {
		http.Error(w, "Request timed out", http.StatusInternalServerError)
		return true
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(sub, prefix), "/")
	switch {
	case rest == "" && r.Method == http.MethodGet:
		var list []flowRep
		for alias, fl := range f.flows {
			if fl.TopLevel {
				list = append(list, flowRep{ID: fl.ID, Alias: alias})
			}
		}
		writeJSON(w, http.StatusOK, list)
	case rest == "" && r.Method == http.MethodPost:
		var rep flowRep
		_ = json.NewDecoder(r.Body).Decode(&rep)
		if _, ok := f.flows[rep.Alias]; ok || !rep.TopLevel || rep.BuiltIn {
			w.WriteHeader(http.StatusConflict)
			return true
		}
		f.flows[rep.Alias] = &fakeFlow{ID: f.mintID(), TopLevel: true}
		w.WriteHeader(http.StatusCreated)
	default:
		alias, tail, _ := strings.Cut(rest, "/")
		parent, ok := f.flows[alias]
		if !ok {
			http.Error(w, "Parent flow doesn't exist", http.StatusBadRequest)
			return true
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case tail == "executions/execution" && r.Method == http.MethodPost:
			provider, _ := body["provider"].(string)
			parent.Steps = append(parent.Steps, &fakeFlowStep{
				ID: f.mintID(), Provider: provider, Requirement: "DISABLED"})
			w.WriteHeader(http.StatusCreated)
		case tail == "executions/flow" && r.Method == http.MethodPost:
			name, _ := body["alias"].(string)
			f.flows[name] = &fakeFlow{ID: f.mintID()}
			parent.Steps = append(parent.Steps, &fakeFlowStep{
				ID: f.mintID(), Subflow: name, Requirement: "DISABLED"})
			w.WriteHeader(http.StatusCreated)
		case tail == "executions" && r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, f.flowSteps(alias, 0))
		case tail == "executions" && r.Method == http.MethodPut:
			for _, fl := range f.flows {
				for _, s := range fl.Steps {
					if s.ID == body["id"] {
						s.Requirement, _ = body["requirement"].(string)
						w.WriteHeader(http.StatusNoContent)
						return true
					}
				}
			}
			http.Error(w, "Illegal execution", http.StatusNotFound)
		default:
			return false
		}
	}
	return true
}

func (f *fakeKeycloak) mintID() string {
	f.nextID++
	return fmt.Sprintf("uuid-%04d", f.nextID)
}

// handler returns an http.HandlerFunc compatible with httptest.
// We branch on (method, path) — the surface is small enough that a
// hand-rolled mux is clearer than a chi router for a unit test.
func (f *fakeKeycloak) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()

		// Mint admin token (the only non-/admin/realms path).
		if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			f.calls["POST /realms/master/.../token"]++
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "grant_type=password") {
				http.Error(w, "missing grant_type", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(
				`{"access_token":"fake-admin-token","expires_in":60}`))
			return
		}

		// Strip the /admin/realms/{realm}/ prefix.
		const realmPrefix = "/admin/realms/"
		if !strings.HasPrefix(r.URL.Path, realmPrefix) {
			http.NotFound(w, r)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, realmPrefix)
		// rest is "<realm>/<sub>" — drop the realm segment.
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			f.handleRealm(w, r)
			return
		}
		sub := rest[slash+1:]
		if f.handleFlows(w, r, sub) || f.handleStepConfigs(w, r, sub) {
			return
		}

		switch {
		case sub == "clients" && r.Method == http.MethodGet:
			f.calls["GET /clients"]++
			clientID := r.URL.Query().Get("clientId")
			var matches []clientRep
			for _, c := range f.clients {
				if c.ClientID == clientID {
					matches = append(matches, *c)
				}
			}
			writeJSON(w, http.StatusOK, matches)
		case sub == "clients" && r.Method == http.MethodPost:
			f.calls["POST /clients"]++
			var c clientRep
			if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			// Idempotency: real Keycloak returns 409 on duplicate
			// clientId. Tests rely on this branch not firing on the
			// first run.
			for _, existing := range f.clients {
				if existing.ClientID == c.ClientID {
					w.WriteHeader(http.StatusConflict)
					return
				}
			}
			id := f.mintID()
			c.ID = id
			dropEmptyAttributes(&c)
			f.clients[id] = &c
			w.Header().Set("Location",
				fmt.Sprintf("https://fake/admin/realms/r/clients/%s", id))
			w.WriteHeader(http.StatusCreated)
		case strings.HasPrefix(sub, "clients/") &&
			r.Method == http.MethodPut &&
			!strings.Contains(sub, "/"):
			// Will be caught by the more-specific branches below.
			http.NotFound(w, r)
		case strings.HasPrefix(sub, "clients/") &&
			r.Method == http.MethodPut &&
			strings.Count(sub, "/") == 1:
			// PUT /clients/{uuid}
			f.calls["PUT /clients/{uuid}"]++
			uuid := strings.TrimPrefix(sub, "clients/")
			if _, ok := f.clients[uuid]; !ok {
				http.Error(w, "no such client", http.StatusNotFound)
				return
			}
			var c clientRep
			if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			c.ID = uuid
			dropEmptyAttributes(&c)
			f.clients[uuid] = &c
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(sub, "/protocol-mappers/models") &&
			r.Method == http.MethodGet:
			f.calls["GET /clients/{uuid}/protocol-mappers/models"]++
			uuid := strings.TrimSuffix(
				strings.TrimPrefix(sub, "clients/"),
				"/protocol-mappers/models")
			writeJSON(w, http.StatusOK, f.mappers[uuid])
		case strings.HasSuffix(sub, "/protocol-mappers/models") &&
			r.Method == http.MethodPost:
			f.calls["POST /clients/{uuid}/protocol-mappers/models"]++
			uuid := strings.TrimSuffix(
				strings.TrimPrefix(sub, "clients/"),
				"/protocol-mappers/models")
			var m protocolMapperRep
			if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			m.ID = f.mintID()
			f.mappers[uuid] = append(f.mappers[uuid], m)
			w.WriteHeader(http.StatusCreated)
		case strings.Contains(sub, "/protocol-mappers/models/") &&
			r.Method == http.MethodPut:
			f.calls["PUT /clients/{uuid}/protocol-mappers/models/{id}"]++
			// .../clients/{uuid}/protocol-mappers/models/{mapperId}
			parts := strings.Split(sub, "/")
			uuid := parts[1]
			mapperID := parts[len(parts)-1]
			var m protocolMapperRep
			if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			updated := false
			for i := range f.mappers[uuid] {
				if f.mappers[uuid][i].ID == mapperID {
					m.ID = mapperID
					f.mappers[uuid][i] = m
					updated = true
					break
				}
			}
			if !updated {
				http.Error(w, "no such mapper", http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case sub == "client-scopes" && r.Method == http.MethodPost:
			f.calls["POST /client-scopes"]++
			var rep clientScopeRep
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for _, rs := range f.realmScopes {
				if rs.Name == rep.Name {
					http.Error(w, "conflict", http.StatusConflict)
					return
				}
			}
			f.realmScopes = append(f.realmScopes,
				scopeRep{ID: "scope-" + rep.Name, Name: rep.Name})
			f.createdScopes = append(f.createdScopes, rep)
			w.WriteHeader(http.StatusCreated)
		case sub == "client-scopes" && r.Method == http.MethodGet:
			f.calls["GET /client-scopes"]++
			writeJSON(w, http.StatusOK, f.realmScopes)
		case strings.HasSuffix(sub, "/default-client-scopes") &&
			r.Method == http.MethodGet:
			f.calls["GET /clients/{uuid}/default-client-scopes"]++
			uuid := strings.TrimSuffix(
				strings.TrimPrefix(sub, "clients/"),
				"/default-client-scopes")
			var attached []scopeRep
			for _, sid := range f.defaultScopes[uuid] {
				for _, rs := range f.realmScopes {
					if rs.ID == sid {
						attached = append(attached, rs)
					}
				}
			}
			writeJSON(w, http.StatusOK, attached)
		case strings.Contains(sub, "/default-client-scopes/") &&
			r.Method == http.MethodPut:
			f.calls["PUT /clients/{uuid}/default-client-scopes/{sid}"]++
			parts := strings.Split(sub, "/")
			uuid := parts[1]
			sid := parts[len(parts)-1]
			for _, already := range f.defaultScopes[uuid] {
				if already == sid {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
			f.defaultScopes[uuid] = append(f.defaultScopes[uuid], sid)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(sub, "/optional-client-scopes") &&
			r.Method == http.MethodGet:
			f.calls["GET /clients/{uuid}/optional-client-scopes"]++
			uuid := strings.TrimSuffix(
				strings.TrimPrefix(sub, "clients/"),
				"/optional-client-scopes")
			var attached []scopeRep
			for _, sid := range f.optionalScopes[uuid] {
				for _, rs := range f.realmScopes {
					if rs.ID == sid {
						attached = append(attached, rs)
					}
				}
			}
			writeJSON(w, http.StatusOK, attached)
		case strings.Contains(sub, "/optional-client-scopes/") &&
			r.Method == http.MethodPut:
			f.calls["PUT /clients/{uuid}/optional-client-scopes/{sid}"]++
			parts := strings.Split(sub, "/")
			uuid := parts[1]
			sid := parts[len(parts)-1]
			for _, already := range f.optionalScopes[uuid] {
				if already == sid {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
			f.optionalScopes[uuid] = append(f.optionalScopes[uuid], sid)
			w.WriteHeader(http.StatusNoContent)
		case strings.Contains(sub, "/optional-client-scopes/") &&
			r.Method == http.MethodDelete:
			f.calls["DELETE /clients/{uuid}/optional-client-scopes/{sid}"]++
			parts := strings.Split(sub, "/")
			uuid := parts[1]
			sid := parts[len(parts)-1]
			var kept []string
			for _, already := range f.optionalScopes[uuid] {
				if already != sid {
					kept = append(kept, already)
				}
			}
			f.optionalScopes[uuid] = kept
			w.WriteHeader(http.StatusNoContent)
		case sub == "groups" && r.Method == http.MethodGet:
			f.calls["GET /groups"]++
			// Like Keycloak: the search is a case-insensitive substring
			// match, and the answer is the short form (no attributes).
			searchName := strings.ToLower(r.URL.Query().Get("search"))
			var hits []groupRep
			for _, g := range f.groups {
				if searchName == "" ||
					strings.Contains(strings.ToLower(g.Name), searchName) {
					hits = append(hits, groupRep{ID: g.ID, Name: g.Name})
				}
			}
			writeJSON(w, http.StatusOK, hits)
		case sub == "groups" && r.Method == http.MethodPost:
			f.calls["POST /groups"]++
			var g groupRep
			if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			id := f.mintID()
			g.ID = id
			f.groups[id] = &g
			w.Header().Set("Location",
				fmt.Sprintf("https://fake/admin/realms/r/groups/%s", id))
			w.WriteHeader(http.StatusCreated)
		case strings.HasPrefix(sub, "groups/") &&
			strings.Count(sub, "/") == 1 &&
			r.Method == http.MethodGet:
			f.calls["GET /groups/{uuid}"]++
			g, ok := f.groups[strings.TrimPrefix(sub, "groups/")]
			if !ok {
				http.Error(w, "no such group", http.StatusNotFound)
				return
			}
			writeJSON(w, http.StatusOK, g)
		case strings.HasPrefix(sub, "groups/") &&
			strings.Count(sub, "/") == 1 &&
			r.Method == http.MethodPut:
			f.calls["PUT /groups/{uuid}"]++
			id := strings.TrimPrefix(sub, "groups/")
			g, ok := f.groups[id]
			if !ok {
				http.Error(w, "no such group", http.StatusNotFound)
				return
			}
			var in groupRep
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			// Like Keycloak: a sent attribute map replaces the old one.
			g.Name = in.Name
			g.Description = in.Description
			if in.Attributes != nil {
				g.Attributes = in.Attributes
			}
			w.WriteHeader(http.StatusNoContent)
		case sub == "users" && r.Method == http.MethodGet:
			f.calls["GET /users"]++
			username := r.URL.Query().Get("username")
			var hits []userRep
			for _, u := range f.users {
				if username == "" || u.Username == username {
					hits = append(hits, *u)
				}
			}
			writeJSON(w, http.StatusOK, hits)
		case sub == "users" && r.Method == http.MethodPost:
			f.calls["POST /users"]++
			var u userRep
			if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			id := f.mintID()
			u.ID = id
			f.users[id] = &u
			w.Header().Set("Location",
				fmt.Sprintf("https://fake/admin/realms/r/users/%s", id))
			w.WriteHeader(http.StatusCreated)
		case strings.HasSuffix(sub, "/reset-password") &&
			r.Method == http.MethodPut:
			f.calls["PUT /users/{uuid}/reset-password"]++
			uuid := strings.TrimSuffix(
				strings.TrimPrefix(sub, "users/"),
				"/reset-password")
			var cred credentialRep
			if err := json.NewDecoder(r.Body).Decode(&cred); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			f.passwords[uuid] = cred.Value
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(sub, "users/") &&
			strings.HasSuffix(sub, "/groups") &&
			r.Method == http.MethodGet:
			f.calls["GET /users/{uuid}/groups"]++
			uuid := strings.TrimSuffix(
				strings.TrimPrefix(sub, "users/"),
				"/groups")
			var memberships []groupRep
			for _, gid := range f.userGroups[uuid] {
				if g, ok := f.groups[gid]; ok {
					memberships = append(memberships, *g)
				}
			}
			writeJSON(w, http.StatusOK, memberships)
		case strings.Contains(sub, "/groups/") &&
			strings.HasPrefix(sub, "users/") &&
			r.Method == http.MethodPut:
			f.calls["PUT /users/{uuid}/groups/{gid}"]++
			parts := strings.Split(sub, "/")
			userUUID := parts[1]
			gid := parts[len(parts)-1]
			// idempotent
			for _, already := range f.userGroups[userUUID] {
				if already == gid {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
			f.userGroups[userUUID] = append(f.userGroups[userUUID], gid)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w,
				fmt.Sprintf("fakeKeycloak: unhandled %s %s",
					r.Method, r.URL.Path),
				http.StatusNotImplemented)
		}
	}
}

// dropEmptyAttributes mimics Keycloak: an attribute sent with an empty
// value is removed from the client, not stored.
func dropEmptyAttributes(c *clientRep) {
	for k, v := range c.Attributes {
		if v == "" {
			delete(c.Attributes, k)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// runBootstrapOnce is a test helper that points the package at the
// fake Keycloak and runs Bootstrap. Returns the captured stdout +
// the result struct.
func runBootstrapOnce(t *testing.T, fake *fakeKeycloak, opts BootstrapOptions) (*Result, string, error) {
	t.Helper()
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)

	// Point Bootstrap at the fake. Use the package-internal override
	// so the test doesn't have to plumb a *http.Client through the
	// public API.
	prev := httpClientOverride
	httpClientOverride = srv.Client()
	t.Cleanup(func() { httpClientOverride = prev })

	var stdout bytes.Buffer
	opts.KeycloakBaseURL = srv.URL
	opts.InsecureAllowHTTP = true // httptest serves plain http on 127.0.0.1
	opts.Out = &stdout
	opts.Err = io.Discard

	res, err := Bootstrap(context.Background(), opts)
	return res, stdout.String(), err
}

// fullOpts is a minimally-populated BootstrapOptions for tests that
// don't care about every knob. Required fields only; recipe
// defaults fill in the rest via withDefaults().
func fullOpts() BootstrapOptions {
	return BootstrapOptions{
		Realm:             "example",
		AdminUsername:     "admin",
		AdminPassword:     "hunter2",
		MCPResourceURI:    "https://meho.example.test/mcp",
		TenantID:          "438fdfa5-95ae-4303-90d6-8742123234cc",
		AdminUserUsername: "deployer@example.com",
		AdminUserPassword: "deploypw",
	}
}

func TestBootstrap_FreshRealmCreatesEverything(t *testing.T) {
	fake := newFakeKeycloak()
	res, stdout, err := runBootstrapOnce(t, fake, fullOpts())
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	// Five clients created (CLI, approval sign-in, MCP, and the MCP
	// clients of Claude Code and Claude Desktop).
	if len(fake.clients) != 5 {
		t.Errorf("expected 5 clients, got %d", len(fake.clients))
	}
	if res.ApproveClientID != "meho-cli-approve" {
		t.Errorf("ApproveClientID = %q, want meho-cli-approve", res.ApproveClientID)
	}
	if res.CLIClientID != "meho-cli" {
		t.Errorf("CLIClientID = %q, want meho-cli", res.CLIClientID)
	}
	if res.MCPClientID != "meho-mcp" {
		t.Errorf("MCPClientID = %q, want meho-mcp", res.MCPClientID)
	}

	// The CLI and MCP clients have 8 mappers each; the approval client
	// has the same without meho-mcp-audience.
	for uuid, mappers := range fake.mappers {
		names := make(map[string]bool)
		for _, m := range mappers {
			names[m.Name] = true
		}
		if fake.clients[uuid].ClientID == "meho-cli-approve" {
			if len(mappers) != 7 || names["meho-mcp-audience"] {
				t.Errorf("approval client has mappers %v, want 7 without meho-mcp-audience", names)
			}
			continue
		}
		if len(mappers) != 8 {
			t.Errorf("client %s has %d mappers, want 8",
				uuid, len(mappers))
		}
		for _, want := range []string{
			"audience-meho-backplane",
			"meho-mcp-audience",
			"tenant-id",
			"tenant-role",
			"approver",
			"platform-admin",
			"meho-tenants",
			"groups-claim",
		} {
			if !names[want] {
				t.Errorf("client %s missing mapper %q", uuid, want)
			}
		}
	}

	// Each client got 4 default scopes.
	for uuid, scopes := range fake.defaultScopes {
		if len(scopes) != 4 {
			t.Errorf("client %s has %d default scopes, want 4",
				uuid, len(scopes))
		}
	}

	// Three role groups plus the platform group, one user, and the user
	// is in MEHO-Admins and MEHO-Platform-Admins.
	if len(fake.groups) != 4 {
		t.Errorf("expected 4 groups, got %d", len(fake.groups))
	}
	if len(fake.users) != 1 {
		t.Errorf("expected 1 user, got %d", len(fake.users))
	}
	var userID string
	for id := range fake.users {
		userID = id
	}
	if got := fake.passwords[userID]; got != "deploypw" {
		t.Errorf("user password = %q, want deploypw", got)
	}
	if got := fake.userGroupNames(userID); !slices.Equal(got, []string{"MEHO-Admins", "MEHO-Platform-Admins"}) {
		t.Errorf("user groups = %v, want [MEHO-Admins MEHO-Platform-Admins]", got)
	}
	if res.AdminGroupUUID != fake.groupByName("MEHO-Admins").ID {
		t.Errorf("AdminGroupUUID = %q, want the MEHO-Admins UUID", res.AdminGroupUUID)
	}
	if !res.AdminUserCreated {
		t.Errorf("AdminUserCreated = false, want true")
	}

	// Result carries the chart-key summary lines the cobra command
	// prints. (printSummary is invoked by the cobra RunE, not
	// Bootstrap itself; the test exercises Bootstrap directly.)
	foundChartKey := false
	for _, line := range res.ConfigKeysToSet {
		if strings.Contains(line, "config.keycloakCliClientId: meho-cli") {
			foundChartKey = true
			break
		}
	}
	if !foundChartKey {
		t.Errorf("ConfigKeysToSet missing chart key; got: %#v",
			res.ConfigKeysToSet)
	}
	// And Bootstrap's stdout records every mapper / scope event.
	if !strings.Contains(stdout, "minting Keycloak admin token") {
		t.Errorf("stdout missing token-mint progress line; got:\n%s", stdout)
	}
}

func TestBootstrap_IdempotentReRunIsNoOp(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("first Bootstrap: %v", err)
	}
	firstCreatePosts := fake.calls["POST /clients"] +
		fake.calls["POST /clients/{uuid}/protocol-mappers/models"] +
		fake.calls["POST /groups"] +
		fake.calls["POST /users"]

	firstUpdates := fake.calls["PUT /clients/{uuid}/protocol-mappers/models/{id}"] +
		fake.calls["PUT /groups/{uuid}"] +
		fake.calls["PUT /users/{uuid}/groups/{gid}"]

	res, _, err := runBootstrapOnce(t, fake, fullOpts())
	if err != nil {
		t.Fatalf("second Bootstrap: %v", err)
	}
	secondCreatePosts := fake.calls["POST /clients"] +
		fake.calls["POST /clients/{uuid}/protocol-mappers/models"] +
		fake.calls["POST /groups"] +
		fake.calls["POST /users"]
	// Mappers, groups and the group join must not be touched again.
	secondUpdates := fake.calls["PUT /clients/{uuid}/protocol-mappers/models/{id}"] +
		fake.calls["PUT /groups/{uuid}"] +
		fake.calls["PUT /users/{uuid}/groups/{gid}"]
	if secondUpdates != firstUpdates {
		t.Errorf("re-run updated mappers, groups or memberships: first=%d second=%d",
			firstUpdates, secondUpdates)
	}
	for _, line := range res.MapperEventsLog {
		if strings.Contains(line, "mapper") || strings.Contains(line, "group") {
			if !strings.HasPrefix(line, "[skip]") {
				t.Errorf("re-run event %q, want [skip]", line)
			}
		}
	}
	if res.AdminUserCreated || res.AdminUserJoined {
		t.Errorf("re-run created or re-joined the admin user: %+v", res)
	}

	if firstCreatePosts == 0 {
		t.Fatalf("first run did not POST anything — test setup wrong")
	}
	if secondCreatePosts != firstCreatePosts {
		t.Errorf("re-run created more resources: first=%d second=%d",
			firstCreatePosts, secondCreatePosts)
	}
	// Re-run still flips the password? No — second run must not
	// reset the password (silent rotation would be a bug).
	resetCalls := fake.calls["PUT /users/{uuid}/reset-password"]
	if resetCalls != 1 {
		t.Errorf("password reset called %d times across 2 runs; want 1",
			resetCalls)
	}
}

func TestBootstrap_RefusesConfidentialClientName(t *testing.T) {
	opts := fullOpts()
	opts.CLIClientID = "meho-backplane"
	_, _, err := runBootstrapOnce(t, newFakeKeycloak(), opts)
	if err == nil {
		t.Fatalf("expected refusal for meho-backplane client name")
	}
	if !strings.Contains(err.Error(), "meho-backplane") {
		t.Errorf("error should mention meho-backplane; got: %v", err)
	}
}

func TestBootstrap_RefusesTrailingSlashOnMCPURI(t *testing.T) {
	opts := fullOpts()
	opts.MCPResourceURI = "https://meho.example.test/mcp/"
	_, _, err := runBootstrapOnce(t, newFakeKeycloak(), opts)
	if err == nil {
		t.Fatalf("expected refusal for trailing-slash MCP URI")
	}
	if !strings.Contains(err.Error(), "trailing slash") {
		t.Errorf("error should mention trailing slash; got: %v", err)
	}
}

// Skipping the user step still creates the three groups: they carry the
// tenant and the role for people who come from a directory.
func TestBootstrap_SkipUserProvisioningKeepsGroupsOmitsUser(t *testing.T) {
	opts := fullOpts()
	opts.SkipUserProvisioning = true
	opts.AdminUserUsername = ""
	opts.AdminUserPassword = ""
	fake := newFakeKeycloak()
	_, _, err := runBootstrapOnce(t, fake, opts)
	if err != nil {
		t.Fatalf("Bootstrap with skip-user: %v", err)
	}
	if len(fake.groups) != 4 {
		t.Errorf("expected the 3 role groups and the platform group "+
			"when the user step is skipped, got %d", len(fake.groups))
	}
	if len(fake.users) != 0 {
		t.Errorf("expected 0 users when skipped, got %d",
			len(fake.users))
	}
	// All five clients still landed.
	if len(fake.clients) != 5 {
		t.Errorf("expected 5 clients, got %d", len(fake.clients))
	}
}

func TestBootstrap_RequiresMandatoryFlags(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*BootstrapOptions)
		wantErr string
	}{
		{
			name:    "no keycloak url",
			mutate:  func(o *BootstrapOptions) { o.KeycloakBaseURL = "" },
			wantErr: "--keycloak-base-url",
		},
		{
			name:    "no realm",
			mutate:  func(o *BootstrapOptions) { o.Realm = "" },
			wantErr: "--realm",
		},
		{
			name:    "no admin user",
			mutate:  func(o *BootstrapOptions) { o.AdminUsername = "" },
			wantErr: "admin-username",
		},
		{
			name:    "no admin password",
			mutate:  func(o *BootstrapOptions) { o.AdminPassword = "" },
			wantErr: "admin password",
		},
		{
			name:    "no mcp resource uri",
			mutate:  func(o *BootstrapOptions) { o.MCPResourceURI = "" },
			wantErr: "--mcp-resource-uri",
		},
		{
			name:    "no admin user username",
			mutate:  func(o *BootstrapOptions) { o.AdminUserUsername = "" },
			wantErr: "--admin-user-username",
		},
		{
			name:    "no admin user password",
			mutate:  func(o *BootstrapOptions) { o.AdminUserPassword = "" },
			wantErr: "admin user password",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := fullOpts()
			// KeycloakBaseURL is set inside runBootstrapOnce, so for
			// the "no keycloak url" case we have to short-circuit
			// before the fake-server hookup.
			tc.mutate(&opts)
			if tc.name == "no keycloak url" {
				_, err := Bootstrap(context.Background(), opts)
				if err == nil ||
					!strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("err = %v, want substring %q",
						err, tc.wantErr)
				}
				return
			}
			_, _, err := runBootstrapOnce(t, newFakeKeycloak(), opts)
			if err == nil ||
				!strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %v, want substring %q",
					err, tc.wantErr)
			}
		})
	}
}

func TestBootstrap_MapperShapeMatchesReferenceScript(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	// The CLI client has the full set (the approval client has no
	// meho-mcp-audience).
	byName := fake.clientMappers(t, "meho-cli")

	// audience-meho-backplane — emits into `aud`.
	bp := byName["audience-meho-backplane"]
	if bp.ProtocolMapper != "oidc-audience-mapper" {
		t.Errorf("backplane mapper type = %q", bp.ProtocolMapper)
	}
	if bp.Config["included.client.audience"] != "meho-backplane" {
		t.Errorf("backplane mapper audience = %q",
			bp.Config["included.client.audience"])
	}
	if bp.Config["access.token.claim"] != "true" {
		t.Errorf("backplane mapper access.token.claim = %q",
			bp.Config["access.token.claim"])
	}

	// meho-mcp-audience — custom-audience form.
	mcp := byName["meho-mcp-audience"]
	if mcp.Config["included.custom.audience"] != "https://meho.example.test/mcp" {
		t.Errorf("mcp mapper audience = %q",
			mcp.Config["included.custom.audience"])
	}

	// tenant-id / tenant-role / approver — stock User Attribute mappers
	// that read the group attributes. No fixed value anywhere.
	for _, tc := range []struct {
		mapper, attr, jsonType string
	}{
		{"tenant-id", "tenant_id", "String"},
		{"tenant-role", "tenant_role", "String"},
		{"approver", "approver", "boolean"},
		{"platform-admin", "platform_admin", "boolean"},
	} {
		m := byName[tc.mapper]
		if m.ProtocolMapper != "oidc-usermodel-attribute-mapper" {
			t.Errorf("%s mapper type = %q, want oidc-usermodel-attribute-mapper",
				tc.mapper, m.ProtocolMapper)
		}
		want := map[string]string{
			"user.attribute":     tc.attr,
			"claim.name":         tc.attr,
			"jsonType.label":     tc.jsonType,
			"multivalued":        "false",
			"aggregate.attrs":    "false",
			"access.token.claim": "true",
			"id.token.claim":     "false",
		}
		for k, v := range want {
			if m.Config[k] != v {
				t.Errorf("%s config %s = %q, want %q", tc.mapper, k, m.Config[k], v)
			}
		}
		if _, ok := m.Config["claim.value"]; ok {
			t.Errorf("%s carries a fixed claim.value", tc.mapper)
		}
	}

	// meho-tenants — collects meho_tenant from every group of the person
	// into the meho_tenants list.
	mt := byName["meho-tenants"]
	if mt.ProtocolMapper != "oidc-usermodel-attribute-mapper" {
		t.Errorf("meho-tenants mapper type = %q", mt.ProtocolMapper)
	}
	for k, v := range map[string]string{
		"user.attribute":       "meho_tenant",
		"claim.name":           "meho_tenants",
		"jsonType.label":       "String",
		"multivalued":          "true",
		"aggregate.attrs":      "true",
		"access.token.claim":   "true",
		"userinfo.token.claim": "true",
		"id.token.claim":       "false",
	} {
		if mt.Config[k] != v {
			t.Errorf("meho-tenants config %s = %q, want %q", k, mt.Config[k], v)
		}
	}

	// groups-claim — group-membership.
	gc := byName["groups-claim"]
	if gc.ProtocolMapper != "oidc-group-membership-mapper" {
		t.Errorf("groups-claim mapper type = %q", gc.ProtocolMapper)
	}
	if gc.Config["claim.name"] != "groups" {
		t.Errorf("groups claim name = %q", gc.Config["claim.name"])
	}
}

func TestBootstrap_AllFourDefaultScopesApplied(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	want := map[string]bool{
		"scope-basic": false, "scope-roles": false,
		"scope-web-origins": false, "scope-acr": false,
	}
	for _, scopes := range fake.defaultScopes {
		for _, sid := range scopes {
			if _, ok := want[sid]; ok {
				want[sid] = true
			}
		}
		// Reset for the next client; we only need to prove at least
		// one client got all four (both get the same set).
		break
	}
	for sid, seen := range want {
		if !seen {
			t.Errorf("default scope %s not applied", sid)
		}
	}
}

// TestBootstrap_CLIOfflineAccessAssignsScopeAndIdle: with
// CLIOfflineSessionIdleSeconds set (the `--cli-offline-access` flag,
// 48h by default), the device-code CLI client gains `offline_access`
// as an OPTIONAL scope (never default) plus a bounded
// `client.offline.session.idle.timeout` attribute.
func TestBootstrap_CLIOfflineAccessAssignsScopeAndIdle(t *testing.T) {
	fake := newFakeKeycloak()
	opts := fullOpts()
	opts.CLIOfflineSessionIdleSeconds = 172800
	if _, _, err := runBootstrapOnce(t, fake, opts); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	var cliUUID string
	var cliClient *clientRep
	for uuid, c := range fake.clients {
		if c.ClientID == "meho-cli" {
			cliUUID = uuid
			cliClient = c
		}
	}
	if cliClient == nil {
		t.Fatalf("meho-cli client not found")
	}

	// offline_access is attached as an OPTIONAL scope on the CLI client.
	foundOptional := false
	for _, sid := range fake.optionalScopes[cliUUID] {
		if sid == "scope-offline-access" {
			foundOptional = true
			break
		}
	}
	if !foundOptional {
		t.Errorf("meho-cli missing optional scope offline_access; "+
			"got optionalScopes=%v", fake.optionalScopes[cliUUID])
	}

	// ...and NOT as a default scope (else every device login would mint
	// an offline token even with --offline=false).
	for _, sid := range fake.defaultScopes[cliUUID] {
		if sid == "scope-offline-access" {
			t.Errorf("meho-cli has offline_access as DEFAULT — must be " +
				"optional only")
		}
	}

	// The per-client offline-session idle timeout is bounded to the
	// requested value (Keycloak attr client.offline.session.idle.timeout).
	if got := cliClient.Attributes["client.offline.session.idle.timeout"]; got != "172800" {
		t.Errorf("client.offline.session.idle.timeout = %q, want 172800", got)
	}
}

// TestBootstrap_ZeroLeavesCLIOfflineAccessOff: with
// `--cli-offline-access=0` (CLIOfflineSessionIdleSeconds = 0) the CLI
// client gets no offline_access scope and no offline-session-idle
// attribute.
func TestBootstrap_ZeroLeavesCLIOfflineAccessOff(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	var cliUUID string
	var cliClient *clientRep
	for uuid, c := range fake.clients {
		if c.ClientID == "meho-cli" {
			cliUUID = uuid
			cliClient = c
		}
	}
	if cliClient == nil {
		t.Fatalf("meho-cli client not found")
	}
	for _, sid := range fake.optionalScopes[cliUUID] {
		if sid == "scope-offline-access" {
			t.Errorf("--cli-offline-access=0 assigned offline_access " +
				"to meho-cli")
		}
	}
	if _, ok := cliClient.Attributes["client.offline.session.idle.timeout"]; ok {
		t.Errorf("--cli-offline-access=0 set " +
			"client.offline.session.idle.timeout on meho-cli")
	}
}

// TestBootstrap_ZeroRemovesExistingCLIOfflineAccess: a run with the
// default gives the CLI client the long login. A later run with
// `--cli-offline-access=0` takes it away again: the optional scope is
// removed and the idle limit is dropped. A client PUT alone would not
// do that, since Keycloak never changes scope assignments on update.
// A third run with 0 changes nothing more.
func TestBootstrap_ZeroRemovesExistingCLIOfflineAccess(t *testing.T) {
	fake := newFakeKeycloak()
	withLongLogin := fullOpts()
	withLongLogin.CLIOfflineSessionIdleSeconds = 172800
	if _, _, err := runBootstrapOnce(t, fake, withLongLogin); err != nil {
		t.Fatalf("first Bootstrap: %v", err)
	}
	cliUUID := fake.clientUUID(t, "meho-cli")
	if !fake.hasOptionalScope(cliUUID, "scope-offline-access") {
		t.Fatalf("first run did not assign offline_access to meho-cli")
	}

	const deleteKey = "DELETE /clients/{uuid}/optional-client-scopes/{sid}"
	res, _, err := runBootstrapOnce(t, fake, fullOpts())
	if err != nil {
		t.Fatalf("second Bootstrap (=0): %v", err)
	}
	if fake.hasOptionalScope(cliUUID, "scope-offline-access") {
		t.Errorf("--cli-offline-access=0 left offline_access on meho-cli; "+
			"got optionalScopes=%v", fake.optionalScopes[cliUUID])
	}
	if got := fake.calls[deleteKey]; got != 1 {
		t.Errorf("DELETE optional scope called %d times, want 1", got)
	}
	if !hasEvent(res, "[removed] optional scope offline_access") {
		t.Errorf("events do not report the removal:\n%v", res.MapperEventsLog)
	}
	if v, ok := fake.clients[cliUUID].Attributes["client.offline.session.idle.timeout"]; ok {
		t.Errorf("--cli-offline-access=0 left "+
			"client.offline.session.idle.timeout=%q on meho-cli", v)
	}
	// The MCP client keeps its long login.
	if !fake.hasOptionalScope(fake.clientUUID(t, "meho-mcp"), "scope-offline-access") {
		t.Errorf("--cli-offline-access=0 removed offline_access from meho-mcp")
	}

	if res, _, err = runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("third Bootstrap (=0): %v", err)
	}
	if got := fake.calls[deleteKey]; got != 1 {
		t.Errorf("third run called DELETE again: total %d, want 1", got)
	}
	if !hasEvent(res, "[skip]    optional scope offline_access (not assigned)") {
		t.Errorf("third run does not report the skip:\n%v", res.MapperEventsLog)
	}
}

// TestBootstrapClientsCmd_CLIOfflineAccessFlagDefault: the CLI client
// gets the long login by default (48h); a bare flag means the same.
func TestBootstrapClientsCmd_CLIOfflineAccessFlagDefault(t *testing.T) {
	f := newBootstrapClientsCmd().Flags().Lookup("cli-offline-access")
	if f == nil {
		t.Fatalf("--cli-offline-access flag not registered")
	}
	if f.DefValue != "172800" {
		t.Errorf("--cli-offline-access default = %q, want 172800", f.DefValue)
	}
	if f.NoOptDefVal != "172800" {
		t.Errorf("bare --cli-offline-access = %q, want 172800", f.NoOptDefVal)
	}
}

// TestBootstrapClientsCmd_CLIOfflineAccessZeroParses: `=0` is accepted
// and turns the long CLI login off.
func TestBootstrapClientsCmd_CLIOfflineAccessZeroParses(t *testing.T) {
	cmd := newBootstrapClientsCmd()
	if err := cmd.Flags().Parse([]string{"--cli-offline-access=0"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	got, err := cmd.Flags().GetInt("cli-offline-access")
	if err != nil || got != 0 {
		t.Errorf("--cli-offline-access=0 parsed as %d (err %v), want 0", got, err)
	}
}

// TestBootstrap_RejectsNegativeCLIOfflineIdle pins that validate()
// rejects a negative --cli-offline-access value (0 = off is fine; a
// negative idle timeout is nonsensical and would otherwise be sent to
// Keycloak verbatim).
func TestBootstrap_RejectsNegativeCLIOfflineIdle(t *testing.T) {
	opts := fullOpts()
	opts.KeycloakBaseURL = "https://keycloak.example.test"
	opts.CLIOfflineSessionIdleSeconds = -1
	err := opts.withDefaults().validate()
	if err == nil {
		t.Fatal("expected validate() to reject a negative " +
			"--cli-offline-access value")
	}
	if !strings.Contains(err.Error(), "--cli-offline-access") {
		t.Errorf("error = %v, want mention of --cli-offline-access", err)
	}
}

func TestBootstrap_CLIClientHasDeviceGrantAttribute(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	var cliClient *clientRep
	for _, c := range fake.clients {
		if c.ClientID == "meho-cli" {
			cliClient = c
		}
	}
	if cliClient == nil {
		t.Fatalf("meho-cli client not found")
	}
	if got := cliClient.Attributes["oauth2.device.authorization.grant.enabled"]; got != "true" {
		t.Errorf("device-grant flag = %q, want true", got)
	}
	if cliClient.PublicClient == nil || !*cliClient.PublicClient {
		t.Errorf("CLI client publicClient = false, want true")
	}
	// The browser flow is on for the fresh sign-in of an approval
	// (#3979), with loopback redirects only.
	if cliClient.StandardFlowEnabled == nil || !*cliClient.StandardFlowEnabled {
		t.Errorf("CLI client standardFlow should be on")
	}
	// CLI versions before 0.44.0 send no PKCE at the device login, and
	// Keycloak checks it there. So the login client must not require a
	// PKCE method.
	if got, ok := cliClient.Attributes["pkce.code.challenge.method"]; ok {
		t.Errorf("CLI client PKCE method = %q, want none", got)
	}
	if !slices.Equal(cliClient.RedirectURIs, []string{"http://127.0.0.1:*"}) {
		t.Errorf("CLI client redirect URIs = %v, want the 127.0.0.1 loopback only", cliClient.RedirectURIs)
	}
	if len(cliClient.WebOrigins) != 0 {
		t.Errorf("CLI client web origins = %v, want none", cliClient.WebOrigins)
	}
}

// A realm made with 0.40.0 or 0.41.0 has `pkce.code.challenge.method=S256`
// on meho-cli, which refuses every `meho login`. A re-run drops it.
func TestBootstrap_RerunDropsPKCEMethodFromCLIClient(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("first Bootstrap: %v", err)
	}
	cliUUID := fake.clientUUID(t, "meho-cli")
	fake.clients[cliUUID].Attributes["pkce.code.challenge.method"] = "S256"

	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("second Bootstrap: %v", err)
	}
	if got, ok := fake.clients[cliUUID].Attributes["pkce.code.challenge.method"]; ok {
		t.Errorf("second run left pkce.code.challenge.method=%q on meho-cli", got)
	}
	// The clients without a device login keep PKCE.
	for _, id := range []string{"meho-cli-approve", "meho-mcp"} {
		c := fake.clients[fake.clientUUID(t, id)]
		if got := c.Attributes["pkce.code.challenge.method"]; got != "S256" {
			t.Errorf("%s PKCE method = %q, want S256", id, got)
		}
	}
}

func TestBootstrap_MCPClientHasStandardFlowAndPKCE(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	var mcpClient *clientRep
	for _, c := range fake.clients {
		if c.ClientID == "meho-mcp" {
			mcpClient = c
		}
	}
	if mcpClient == nil {
		t.Fatalf("meho-mcp not found")
	}
	if mcpClient.StandardFlowEnabled == nil || !*mcpClient.StandardFlowEnabled {
		t.Errorf("MCP client standardFlow should be on")
	}
	if got := mcpClient.Attributes["pkce.code.challenge.method"]; got != "S256" {
		t.Errorf("MCP pkce method = %q, want S256", got)
	}
	if len(mcpClient.RedirectURIs) == 0 {
		t.Errorf("MCP client must have at least one redirect URI")
	}
}

// TestBootstrap_MCPClientDefaultRedirectURIsLoopbackOnly is the
// regression contract for #2793: when no --mcp-redirect-uri is given,
// withDefaults() must apply the loopback-only set covering both host
// forms (localhost + 127.0.0.1). Keycloak matches redirect hosts
// literally, so `http://localhost:*` alone does NOT cover the
// `127.0.0.1` host that mcp-remote's `/oauth/callback` uses (#2666).
// The dead claude.ai cloud callback — structurally unreachable for
// internal-only MEHO (#2744) — must not be defaulted.
func TestBootstrap_MCPClientDefaultRedirectURIsLoopbackOnly(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	var mcpClient *clientRep
	for _, c := range fake.clients {
		if c.ClientID == "meho-mcp" {
			mcpClient = c
		}
	}
	if mcpClient == nil {
		t.Fatalf("meho-mcp not found")
	}

	want := []string{"http://localhost:*", "http://127.0.0.1:*"}
	if !slices.Equal(mcpClient.RedirectURIs, want) {
		t.Errorf("default MCP redirect URIs = %v, want %v",
			mcpClient.RedirectURIs, want)
	}
	for _, uri := range mcpClient.RedirectURIs {
		if strings.Contains(uri, "claude.ai") {
			t.Errorf("default MCP redirect URIs must not include a "+
				"claude.ai cloud callback (internal-only MEHO can never "+
				"exercise it); got %q", uri)
		}
	}
}

// TestBootstrap_MCPClientHasOfflineAccessOptionalScope is the
// regression contract for RDC Wall W7 (#912): Claude Code's MCP
// client always requests `offline_access` for a refresh token, so the
// MCP browser-flow client must carry that scope as an optional client
// scope. The CLI device-code client is deliberately NOT given it —
// device-code clients re-run the device dance instead of holding a
// long-lived refresh token. The test pins both halves of that
// asymmetry plus the idempotency invariant.
func TestBootstrap_MCPClientHasOfflineAccessOptionalScope(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	// Locate the two clients by clientId.
	var cliUUID, mcpUUID string
	for uuid, c := range fake.clients {
		switch c.ClientID {
		case "meho-cli":
			cliUUID = uuid
		case "meho-mcp":
			mcpUUID = uuid
		}
	}
	if cliUUID == "" {
		t.Fatalf("meho-cli client not found")
	}
	if mcpUUID == "" {
		t.Fatalf("meho-mcp not found")
	}

	// MCP client: offline_access is attached as an OPTIONAL scope.
	mcpOpt := fake.optionalScopes[mcpUUID]
	foundOnMCP := false
	for _, sid := range mcpOpt {
		if sid == "scope-offline-access" {
			foundOnMCP = true
			break
		}
	}
	if !foundOnMCP {
		t.Errorf("meho-mcp missing optional scope offline_access; "+
			"got optionalScopes=%v", mcpOpt)
	}

	// MCP client: offline_access is NOT also a default scope (that
	// would mint a refresh token into every flow regardless of
	// whether the client requested it).
	for _, sid := range fake.defaultScopes[mcpUUID] {
		if sid == "scope-offline-access" {
			t.Errorf("meho-mcp has offline_access as DEFAULT — " +
				"must be optional only (else every browser-flow login " +
				"mints a refresh token even when offline_access isn't " +
				"requested)")
		}
	}

	// CLI device-code client: offline_access is NOT attached at all
	// (neither default nor optional). Device-code clients re-run the
	// device dance; a refresh token is more attack surface than
	// re-prompting the operator.
	for _, sid := range fake.optionalScopes[cliUUID] {
		if sid == "scope-offline-access" {
			t.Errorf("meho-cli has offline_access as optional — must " +
				"not have it (RFC 8628 device-code flow doesn't need a " +
				"refresh token; a stolen refresh token is worse than " +
				"re-running the device dance)")
		}
	}
	for _, sid := range fake.defaultScopes[cliUUID] {
		if sid == "scope-offline-access" {
			t.Errorf("meho-cli has offline_access as default — must not")
		}
	}

	// Idempotency contract: re-running the bootstrap against the same
	// realm must not re-PUT the optional scope (the production code
	// pre-checks via listClientOptionalScopes; PUTting again would be
	// harmless against real Keycloak but indicates a regression in
	// the skip-if-already-present path).
	// meho-mcp and the two clients of the AI tool kinds get the scopes.
	putsAfterFirst := fake.calls["PUT /clients/{uuid}/optional-client-scopes/{sid}"]
	mcpClients := 1 + len(toolMCPClients)
	if want := mcpClients * len(requiredMCPOptionalScopes()); putsAfterFirst != want {
		t.Errorf("first run PUT'd optional scopes %d times; want %d",
			putsAfterFirst, want)
	}
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("second Bootstrap: %v", err)
	}
	putsAfterSecond := fake.calls["PUT /clients/{uuid}/optional-client-scopes/{sid}"]
	if putsAfterSecond != putsAfterFirst {
		t.Errorf("re-run PUT'd optional scope again: first=%d second=%d "+
			"(reconcileOptionalScopes idempotency regressed)",
			putsAfterFirst, putsAfterSecond)
	}
}

// TestReadPassword_NonTTYFallbackReadsPipedSecret asserts that when the
// reader is not an *os.File on a TTY (a piped secret, as every unit test
// and shell here-string supplies), readPassword still takes the plain
// buffered line read and returns the secret unchanged — the TTY branch's
// term.ReadPassword only engages for a real terminal.
func TestReadPassword_NonTTYFallbackReadsPipedSecret(t *testing.T) {
	const want = "s3cr3t-from-pipe"
	var errOut bytes.Buffer
	got, err := readPassword(strings.NewReader(want+"\n"), &errOut, "Password: ")
	if err != nil {
		t.Fatalf("readPassword returned error: %v", err)
	}
	if got != want {
		t.Fatalf("readPassword = %q, want %q", got, want)
	}
	if errOut.String() != "Password: " {
		t.Fatalf("prompt written to errOut = %q, want %q", errOut.String(), "Password: ")
	}
}

// TestBootstrap_MCPClientOffersMCPScopes is the regression contract for
// #4002: the Claude Code plugin and the Claude Desktop bundle ask for
// `mcp:read mcp:execute` (plus `mcp:admin` when elevated), and Keycloak
// refuses a login that asks for a scope the client does not offer. So
// bootstrap must create the three scopes in the realm and offer them on
// meho-mcp as optional scopes, and a re-run must not create them again.
func TestBootstrap_MCPClientOffersMCPScopes(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	want := []string{"mcp:read", "mcp:execute", "mcp:admin"}

	if len(fake.createdScopes) != len(want) {
		t.Fatalf("created %d client scopes, want %d: %+v",
			len(fake.createdScopes), len(want), fake.createdScopes)
	}
	for i, rep := range fake.createdScopes {
		if rep.Name != want[i] {
			t.Errorf("created scope %d = %q, want %q", i, rep.Name, want[i])
		}
		if rep.Protocol != "openid-connect" {
			t.Errorf("scope %s protocol = %q, want openid-connect",
				rep.Name, rep.Protocol)
		}
		if rep.Attributes["include.in.token.scope"] != "true" {
			t.Errorf("scope %s must set include.in.token.scope=true "+
				"(the backplane reads mcp:admin from the scope claim)",
				rep.Name)
		}
	}

	var cliUUID, mcpUUID string
	for uuid, c := range fake.clients {
		switch c.ClientID {
		case "meho-cli":
			cliUUID = uuid
		case "meho-mcp":
			mcpUUID = uuid
		}
	}
	has := func(ids []string, id string) bool {
		for _, got := range ids {
			if got == id {
				return true
			}
		}
		return false
	}
	for _, name := range want {
		id := "scope-" + name
		if !has(fake.optionalScopes[mcpUUID], id) {
			t.Errorf("meho-mcp missing optional scope %s; got %v",
				name, fake.optionalScopes[mcpUUID])
		}
		if has(fake.defaultScopes[mcpUUID], id) {
			t.Errorf("meho-mcp has %s as DEFAULT — must be optional", name)
		}
		if has(fake.optionalScopes[cliUUID], id) ||
			has(fake.defaultScopes[cliUUID], id) {
			t.Errorf("meho-cli must not get %s", name)
		}
	}

	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("second Bootstrap: %v", err)
	}
	if got := fake.calls["POST /client-scopes"]; got != len(want) {
		t.Errorf("POST /client-scopes called %d times across 2 runs; "+
			"want %d (re-run must skip existing scopes)", got, len(want))
	}
}

// groupByName returns the stored group with this exact name, or nil.
// clientUUID finds a client in the fake by its clientId.
func (f *fakeKeycloak) clientUUID(t *testing.T, clientID string) string {
	t.Helper()
	for uuid, c := range f.clients {
		if c.ClientID == clientID {
			return uuid
		}
	}
	t.Fatalf("client %s not found", clientID)
	return ""
}

// hasEvent reports whether the run logged the given event line.
func hasEvent(res *Result, want string) bool {
	for _, e := range res.MapperEventsLog {
		if e == want {
			return true
		}
	}
	return false
}

// hasOptionalScope reports whether the scope is optional on the client.
func (f *fakeKeycloak) hasOptionalScope(clientUUID, scopeID string) bool {
	for _, sid := range f.optionalScopes[clientUUID] {
		if sid == scopeID {
			return true
		}
	}
	return false
}

func (f *fakeKeycloak) groupByName(name string) *groupRep {
	for _, g := range f.groups {
		if g.Name == name {
			return g
		}
	}
	return nil
}

// userGroupNames returns the sorted names of the groups the user is in.
func (f *fakeKeycloak) userGroupNames(userUUID string) []string {
	var names []string
	for _, gid := range f.userGroups[userUUID] {
		if g, ok := f.groups[gid]; ok {
			names = append(names, g.Name)
		}
	}
	slices.Sort(names)
	return names
}

// clientMappers returns the mappers stored on the client with this
// clientId, keyed by mapper name.
func (f *fakeKeycloak) clientMappers(t *testing.T, clientID string) map[string]protocolMapperRep {
	t.Helper()
	for uuid, c := range f.clients {
		if c.ClientID == clientID {
			byName := map[string]protocolMapperRep{}
			for _, m := range f.mappers[uuid] {
				byName[m.Name] = m
			}
			return byName
		}
	}
	t.Fatalf("client %s not found", clientID)
	return nil
}

// The three groups carry the decided attributes: the tenant from
// --tenant-id and the role per group. No SA-Operators or Approvers group
// is made.
func TestBootstrap_CreatesThreeRoleGroupsWithAttributes(t *testing.T) {
	fake := newFakeKeycloak()
	opts := fullOpts()
	if _, _, err := runBootstrapOnce(t, fake, opts); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	tenant := []string{opts.TenantID}
	mt := func(role string) []string { return []string{opts.TenantID + ":main:" + role} }
	want := map[string]map[string][]string{
		"MEHO-Readers": {
			"tenant_id": tenant, "tenant_role": {"read_only"}, "meho_tenant": mt("Readers"),
		},
		"MEHO-Operators": {
			"tenant_id": tenant, "tenant_role": {"operator"}, "meho_tenant": mt("Operators"),
		},
		"MEHO-Admins": {
			"tenant_id": tenant, "tenant_role": {"tenant_admin"}, "meho_tenant": mt("Admins"),
		},
		"MEHO-Platform-Admins": {"platform_admin": {"true"}},
	}
	for _, name := range []string{"MEHO-SA-Operators", "MEHO-Approvers"} {
		if fake.groupByName(name) != nil {
			t.Errorf("group %s must not be made", name)
		}
	}
	for name, attrs := range want {
		g := fake.groupByName(name)
		if g == nil {
			t.Errorf("group %s not created", name)
			continue
		}
		if len(g.Attributes) != len(attrs) {
			t.Errorf("group %s attributes = %v, want %v", name, g.Attributes, attrs)
			continue
		}
		for k, v := range attrs {
			if !slices.Equal(g.Attributes[k], v) {
				t.Errorf("group %s %s = %v, want %v", name, k, g.Attributes[k], v)
			}
		}
	}
}

// A realm made by the older version of the command has fixed-value
// tenant-id / tenant-role mappers on both clients and a `meho-admins`
// group with the admin user in it. A run replaces the two fixed mappers
// with User Attribute mappers, adds the approver mapper, creates the
// three groups and puts the admin user in MEHO-Admins. Old groups are
// left alone. A second run then changes nothing.
func TestBootstrap_UpgradeReplacesFixedValueMappers(t *testing.T) {
	fake := newFakeKeycloak()
	opts := fullOpts().withDefaults()
	oldFixed := func(name, claim, value string) protocolMapperRep {
		return protocolMapperRep{
			ID:             "mapper-old-" + name,
			Name:           name,
			Protocol:       "openid-connect",
			ProtocolMapper: "oidc-hardcoded-claim-mapper",
			Config: map[string]string{
				"claim.name":           claim,
				"claim.value":          value,
				"jsonType.label":       "String",
				"id.token.claim":       "false",
				"access.token.claim":   "true",
				"userinfo.token.claim": "false",
			},
		}
	}
	for _, c := range []*clientRep{opts.desiredCLIClient(), opts.desiredMCPClient()} {
		c.ID = "uuid-old-" + c.ClientID
		fake.clients[c.ID] = c
		fake.mappers[c.ID] = []protocolMapperRep{
			oldFixed("tenant-id", "tenant_id", opts.TenantID),
			oldFixed("tenant-role", "tenant_role", "tenant_admin"),
		}
	}
	fake.groups["uuid-old-group"] = &groupRep{ID: "uuid-old-group", Name: "meho-admins"}
	fake.users["uuid-old-user"] = &userRep{ID: "uuid-old-user", Username: opts.AdminUserUsername}
	fake.userGroups["uuid-old-user"] = []string{"uuid-old-group"}

	res, _, err := runBootstrapOnce(t, fake, fullOpts())
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	for _, clientID := range []string{"meho-cli", "meho-mcp"} {
		byName := fake.clientMappers(t, clientID)
		if len(byName) != 8 {
			t.Errorf("%s has %d mappers, want 8", clientID, len(byName))
		}
		for name, m := range byName {
			if m.ProtocolMapper == "oidc-hardcoded-claim-mapper" {
				t.Errorf("%s still has fixed-value mapper %s", clientID, name)
			}
		}
		for _, name := range []string{"tenant-id", "tenant-role", "approver"} {
			if got := byName[name].ProtocolMapper; got != "oidc-usermodel-attribute-mapper" {
				t.Errorf("%s mapper %s type = %q", clientID, name, got)
			}
		}
	}
	replaced := 0
	for _, line := range res.MapperEventsLog {
		if strings.Contains(line, "replaced oidc-hardcoded-claim-mapper with oidc-usermodel-attribute-mapper") {
			replaced++
		}
	}
	if replaced != 4 {
		t.Errorf("got %d mapper-replaced events, want 4 (2 mappers x 2 clients): %v",
			replaced, res.MapperEventsLog)
	}

	if fake.groupByName("meho-admins") == nil {
		t.Errorf("old meho-admins group was removed; old groups must stay")
	}
	if got := fake.userGroupNames("uuid-old-user"); !slices.Equal(got, []string{"MEHO-Admins", "MEHO-Platform-Admins", "meho-admins"}) {
		t.Errorf("admin user groups = %v, want [MEHO-Admins MEHO-Platform-Admins meho-admins]", got)
	}
	if res.AdminUserCreated || !res.AdminUserJoined {
		t.Errorf("want an existing user that joined MEHO-Admins, got %+v", res)
	}
	if n := fake.calls["PUT /users/{uuid}/reset-password"]; n != 0 {
		t.Errorf("existing user's password reset %d times, want 0", n)
	}

	putsBefore := fake.calls["PUT /clients/{uuid}/protocol-mappers/models/{id}"] +
		fake.calls["PUT /groups/{uuid}"] + fake.calls["POST /groups"] +
		fake.calls["POST /clients/{uuid}/protocol-mappers/models"]
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("second Bootstrap: %v", err)
	}
	putsAfter := fake.calls["PUT /clients/{uuid}/protocol-mappers/models/{id}"] +
		fake.calls["PUT /groups/{uuid}"] + fake.calls["POST /groups"] +
		fake.calls["POST /clients/{uuid}/protocol-mappers/models"]
	if putsAfter != putsBefore {
		t.Errorf("second run after the upgrade changed mappers or groups: %d -> %d",
			putsBefore, putsAfter)
	}
}

// A role group whose attributes were changed by hand is set back. Only
// the three keys the command owns change: other attributes stay, and
// `approver` is removed from the three role groups.
func TestBootstrap_FixesChangedGroupAttributes(t *testing.T) {
	fake := newFakeKeycloak()
	fake.groups["uuid-ops"] = &groupRep{
		ID: "uuid-ops", Name: "MEHO-Operators",
		Attributes: map[string][]string{
			"tenant_id":   {"11111111-1111-1111-1111-111111111111"},
			"tenant_role": {"tenant_admin"},
			"note":        {"kept"},
		},
	}
	fake.groups["uuid-readers"] = &groupRep{
		ID: "uuid-readers", Name: "MEHO-Readers",
		Attributes: map[string][]string{
			"tenant_id":   {fullOpts().TenantID},
			"tenant_role": {"read_only"},
			"approver":    {"true"},
		},
	}
	res, _, err := runBootstrapOnce(t, fake, fullOpts())
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	ops := fake.groups["uuid-ops"].Attributes
	if !slices.Equal(ops["tenant_role"], []string{"operator"}) ||
		!slices.Equal(ops["tenant_id"], []string{fullOpts().TenantID}) {
		t.Errorf("MEHO-Operators attributes not fixed: %v", ops)
	}
	if !slices.Equal(ops["note"], []string{"kept"}) {
		t.Errorf("MEHO-Operators lost an attribute the command does not own: %v", ops)
	}
	if _, ok := fake.groups["uuid-readers"].Attributes["approver"]; ok {
		t.Errorf("MEHO-Readers still has approver: %v", fake.groups["uuid-readers"].Attributes)
	}
	if n := fake.calls["PUT /groups/{uuid}"]; n != 2 {
		t.Errorf("PUT /groups/{uuid} called %d times, want 2", n)
	}
	if n := fake.calls["POST /groups"]; n != 2 {
		t.Errorf("POST /groups called %d times, want 2 (the missing groups)", n)
	}
	for name, change := range map[string]string{
		"MEHO-Operators": "tenant_role: [tenant_admin] -> [operator]",
		"MEHO-Readers":   "approver: [true] -> (removed)",
	} {
		found := false
		for _, line := range res.MapperEventsLog {
			if strings.HasPrefix(line, "[updated] group "+name+": ") && strings.Contains(line, change) {
				found = true
			}
		}
		if !found {
			t.Errorf("no [updated] event for %s with %q: %v", name, change, res.MapperEventsLog)
		}
	}
}

// The dry run lists the three groups with their attributes.
func TestBootstrap_DryRunListsRoleGroups(t *testing.T) {
	opts := fullOpts()
	opts.DryRun = true
	_, stdout, err := runBootstrapOnce(t, newFakeKeycloak(), opts)
	if err != nil {
		t.Fatalf("Bootstrap dry-run: %v", err)
	}
	want := "MEHO-Readers: tenant_id=" + opts.TenantID +
		" tenant_role=read_only meho_tenant=" + opts.TenantID + ":main:Readers"
	if !strings.Contains(stdout, want) {
		t.Errorf("dry-run stdout missing %q; got:\n%s", want, stdout)
	}
	for _, name := range []string{"MEHO-SA-Operators", "MEHO-Approvers"} {
		if strings.Contains(stdout, name) {
			t.Errorf("dry-run stdout names %s; got:\n%s", name, stdout)
		}
	}
}

// A realm that has MEHO-SA-Operators and MEHO-Approvers groups keeps them
// as they are: the command neither changes nor removes them.
func TestBootstrap_LeavesOlderRoleGroupsAlone(t *testing.T) {
	fake := newFakeKeycloak()
	old := map[string][]string{"tenant_role": {"read_only"}, "approver": {"true"}}
	fake.groups["uuid-appr"] = &groupRep{ID: "uuid-appr", Name: "MEHO-Approvers", Attributes: old}
	fake.groups["uuid-sa"] = &groupRep{
		ID: "uuid-sa", Name: "MEHO-SA-Operators", Attributes: map[string][]string{"tenant_role": {"operator"}},
	}
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if g := fake.groups["uuid-appr"]; g == nil || !slices.Equal(g.Attributes["approver"], []string{"true"}) {
		t.Errorf("MEHO-Approvers changed: %v", g)
	}
	if g := fake.groups["uuid-sa"]; g == nil || !slices.Equal(g.Attributes["tenant_role"], []string{"operator"}) {
		t.Errorf("MEHO-SA-Operators changed: %v", g)
	}
}

// --tenant-role and --admin-group-name are gone: the role comes from the
// group, and the first admin always joins MEHO-Admins. A script that
// still passes one stops before any Keycloak call.
func TestBootstrapClientsCmd_RemovedFlagsStop(t *testing.T) {
	for _, flag := range []string{"--tenant-role", "--admin-group-name"} {
		t.Run(flag, func(t *testing.T) {
			cmd := newBootstrapClientsCmd()
			cmd.SetArgs([]string{
				"--keycloak-base-url", "https://keycloak.example.com",
				"--realm", "meho", flag, "x",
			})
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), "unknown flag: "+flag) {
				t.Errorf("err = %v, want unknown flag: %s", err, flag)
			}
		})
	}
}

// TestBootstrap_ClientDescriptionsFitKeycloak pins the 255-character
// limit of Keycloak's client description column: a longer description
// makes the client create fail with HTTP 500.
func TestBootstrap_ClientDescriptionsFitKeycloak(t *testing.T) {
	opts := fullOpts().withDefaults()
	clients := []*clientRep{opts.desiredCLIClient(), opts.desiredCLIApproveClient(), opts.desiredMCPClient()}
	for _, c := range append(clients, opts.desiredToolMCPClients()...) {
		if n := len(c.Description); n > 255 {
			t.Errorf("%s description is %d characters, want at most 255", c.ClientID, n)
		}
	}
}

// TestBootstrap_ApproveClientShape checks the client of the approval
// sign-in (#5515): browser sign-in with PKCE on a 127.0.0.1 loopback
// only, no device flow, no offline_access, the four default scopes.
func TestBootstrap_ApproveClientShape(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	var c *clientRep
	for _, rep := range fake.clients {
		if rep.ClientID == "meho-cli-approve" {
			c = rep
		}
	}
	if c == nil {
		t.Fatal("meho-cli-approve client not created")
	}
	if c.PublicClient == nil || !*c.PublicClient || c.StandardFlowEnabled == nil || !*c.StandardFlowEnabled {
		t.Errorf("want a public client with the browser flow: %+v", c)
	}
	if c.DirectAccessGrantsEnabled == nil || *c.DirectAccessGrantsEnabled {
		t.Errorf("direct access grants must be off")
	}
	if got := c.Attributes["oauth2.device.authorization.grant.enabled"]; got != "false" {
		t.Errorf("device flow = %q, want false", got)
	}
	if got := c.Attributes["pkce.code.challenge.method"]; got != "S256" {
		t.Errorf("PKCE = %q, want S256", got)
	}
	if got := c.Attributes["use.refresh.tokens"]; got != "false" {
		t.Errorf("refresh tokens = %q, want false", got)
	}
	if got := c.Attributes["access.token.lifespan"]; got != "900" {
		t.Errorf("access token lifespan = %q, want 900 (the approval window)", got)
	}
	if !slices.Equal(c.RedirectURIs, []string{"http://127.0.0.1:*"}) {
		t.Errorf("redirect URIs = %v", c.RedirectURIs)
	}
	if len(c.OptionalClientScopes) != 0 {
		t.Errorf("optional scopes = %v, want none (no offline_access)", c.OptionalClientScopes)
	}
	if got := fake.defaultScopes[c.ID]; len(got) != 4 {
		t.Errorf("default scopes = %v, want the four", got)
	}
	flow := fake.flows[approvalFlowAlias]
	if flow == nil {
		t.Fatalf("login flow %q not created", approvalFlowAlias)
	}
	if got := c.AuthenticationFlowBindingOverrides["browser"]; got != flow.ID {
		t.Errorf("browser flow of the approval client = %q, want %q", got, flow.ID)
	}
}

// The approval client's login flow has the password form and the
// one-time code step, and nothing else.
func TestBootstrap_ApprovalFlowSteps(t *testing.T) {
	fake := newFakeKeycloak()
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if got := approvalFlowStepLines(fake); !slices.Equal(got, wantApprovalFlowStepLines) {
		t.Errorf("steps = %v, want %v", got, wantApprovalFlowStepLines)
	}
	if got := levelSettingsOf(fake); !maps.Equal(got, approvalLevelSettings()) {
		t.Errorf("settings of the level step = %v, want %v", got, approvalLevelSettings())
	}
	if got, _ := fake.realmAttr(levelMapAttribute); got != `{"meho-approve":2,"meho-touch":3}` {
		t.Errorf("acr.loa.map = %q, want meho-approve at level 2 and meho-touch at level 3", got)
	}
	if _, ok := fake.realmAttr("frontendUrl"); !ok {
		t.Error("the other realm attributes were dropped")
	}
	// Only the approval client is bound to a flow of its own.
	for _, c := range fake.clients {
		if c.ClientID != "meho-cli-approve" && len(c.AuthenticationFlowBindingOverrides) > 0 {
			t.Errorf("client %s has a login flow binding", c.ClientID)
		}
	}
}

// seedApprovalFlow gives the fake realm the approval flow with all its
// steps, as a finished run leaves it.
func seedApprovalFlow(fake *fakeKeycloak) *fakeFlow {
	flow := &fakeFlow{ID: "flow-existing", TopLevel: true}
	fake.flows[approvalFlowAlias] = flow
	for _, s := range approvalFlowSteps() {
		if s.Subflow != "" {
			fake.flows[s.Subflow] = &fakeFlow{ID: fake.mintID()}
		}
		step := &fakeFlowStep{
			ID: fake.mintID(), Provider: s.Provider, Subflow: s.Subflow, Requirement: s.Requirement,
		}
		if s.Provider == approvalLevelStep {
			step.Config = fake.mintID()
			fake.setStepSettings(step.Config, approvalLevelSettings())
		}
		fake.flows[s.Parent].Steps = append(fake.flows[s.Parent].Steps, step)
	}
	fake.setRealmAttr(levelMapAttribute, `{"meho-approve":2}`)
	return flow
}

// approvalFlowStepLines lists the approval flow's steps of the fake as
// "<level> <name> <requirement>" lines.
func approvalFlowStepLines(fake *fakeKeycloak) []string {
	var got []string
	for _, s := range fake.flowSteps(approvalFlowAlias, 0) {
		name, _ := s["providerId"].(string)
		if s["authenticationFlow"] == true {
			name = s["displayName"].(string)
		}
		got = append(got, fmt.Sprintf("%d %s %s", s["level"], name, s["requirement"]))
	}
	return got
}

var wantApprovalFlowStepLines = []string{
	"0 " + approvalLevelFlowAlias + " CONDITIONAL",
	"1 conditional-level-of-authentication REQUIRED",
	"1 auth-username-password-form REQUIRED",
	"1 " + approvalCodeFlowAlias + " CONDITIONAL",
	"2 conditional-user-configured REQUIRED",
	"2 auth-otp-form REQUIRED",
}

// levelSettingsOf returns the settings of the level step of the fake's
// approval flow; nil when it has none.
func levelSettingsOf(fake *fakeKeycloak) map[string]string {
	for _, s := range fake.flows[approvalLevelFlowAlias].Steps {
		if s.Provider == approvalLevelStep && s.Config != "" {
			return fake.stepSettings(s.Config)
		}
	}
	return nil
}

// A finished flow is kept without a change; an existing approval client
// without the binding gets it, and gets the token settings of the
// approval client.
func TestBootstrap_ReRunKeepsFlowAndBindsExistingClient(t *testing.T) {
	fake := newFakeKeycloak()
	seedTouchFlow(fake)
	seedApprovalFlow(fake)
	old := fullOpts().withDefaults().desiredCLIApproveClient()
	old.ID = "uuid-existing-approve"
	old.Attributes["use.refresh.tokens"] = "true"
	delete(old.Attributes, "access.token.lifespan")
	fake.clients[old.ID] = old

	res, _, err := runBootstrapOnce(t, fake, fullOpts())
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if got := fake.clients[old.ID].AuthenticationFlowBindingOverrides["browser"]; got != "flow-existing" {
		t.Errorf("browser flow = %q, want flow-existing", got)
	}
	if got := fake.clients[old.ID].Attributes; got["use.refresh.tokens"] != "false" || got["access.token.lifespan"] != "900" {
		t.Errorf("token settings of the existing approval client = %v, want no refresh token and 900", got)
	}
	if n := fake.calls["POST /authentication/flows..."] + fake.calls["PUT /authentication/flows..."]; n != 0 {
		t.Errorf("changed the flow API %d times, want 0", n)
	}
	if !slices.Contains(res.MapperEventsLog, `[skip] login flow "meho approval sign-in level" exists`) {
		t.Errorf("events miss the kept flow line: %v", res.MapperEventsLog)
	}
}

// A run that stops at any call of the flow setup leaves a half-made
// flow. The next run finishes it and binds the approval client to it.
func TestBootstrap_FinishesAFlowSetupThatStoppedHalfWay(t *testing.T) {
	// The touch flow is there already, so the last two flow API calls of
	// a run only read it (the flow list and its steps). The loop stops at
	// the calls that set up the approval flow.
	clean := newFakeKeycloak()
	seedTouchFlow(clean)
	if _, _, err := runBootstrapOnce(t, clean, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	setupCalls := clean.flowCalls - 2
	if setupCalls < 10 {
		t.Fatalf("a clean run made %d flow API calls, want the whole setup", setupCalls)
	}
	for stopAt := 1; stopAt <= setupCalls; stopAt++ {
		t.Run(fmt.Sprintf("stop at call %d", stopAt), func(t *testing.T) {
			fake := newFakeKeycloak()
			seedTouchFlow(fake)
			fake.failFlowCallAt = stopAt
			if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err == nil {
				t.Fatal("the stopped run reported no error")
			}
			for _, c := range fake.clients {
				if c.ClientID == "meho-cli-approve" {
					t.Fatal("the stopped run made the approval client")
				}
			}

			res, _, err := runBootstrapOnce(t, fake, fullOpts())
			if err != nil {
				t.Fatalf("the next run: %v", err)
			}
			if got := approvalFlowStepLines(fake); !slices.Equal(got, wantApprovalFlowStepLines) {
				t.Errorf("steps = %v, want %v", got, wantApprovalFlowStepLines)
			}
			flow := fake.flows[approvalFlowAlias]
			for _, c := range fake.clients {
				if c.ClientID == "meho-cli-approve" && c.AuthenticationFlowBindingOverrides["browser"] != flow.ID {
					t.Errorf("browser flow of the approval client = %q, want %q", c.AuthenticationFlowBindingOverrides["browser"], flow.ID)
				}
			}
			// A stop after the last change leaves a finished flow, so the
			// next run keeps it.
			finished := slices.ContainsFunc(res.MapperEventsLog, func(e string) bool {
				return strings.HasPrefix(e, `[created] login flow "meho approval sign-in level"`) ||
					strings.HasPrefix(e, `[updated] login flow "meho approval sign-in level": finished`) ||
					e == `[skip] login flow "meho approval sign-in level" exists`
			})
			if !finished {
				t.Errorf("events miss the flow line: %v", res.MapperEventsLog)
			}
		})
	}
}

// A flow with a step the bootstrap does not make is kept as it is, and
// the approval client is not bound to it.
func TestBootstrap_DoesNotBindAFlowWithOtherSteps(t *testing.T) {
	fake := newFakeKeycloak()
	seedTouchFlow(fake)
	flow := seedApprovalFlow(fake)
	flow.Steps = append(flow.Steps, &fakeFlowStep{
		ID: fake.mintID(), Provider: "auth-cookie", Requirement: "ALTERNATIVE"})

	res, _, err := runBootstrapOnce(t, fake, fullOpts())
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	for _, c := range fake.clients {
		if c.ClientID == "meho-cli-approve" && len(c.AuthenticationFlowBindingOverrides) != 0 {
			t.Errorf("the approval client is bound to %v, want no binding", c.AuthenticationFlowBindingOverrides)
		}
	}
	if n := fake.calls["POST /authentication/flows..."] + fake.calls["PUT /authentication/flows..."]; n != 0 {
		t.Errorf("changed the flow API %d times, want 0", n)
	}
	want := `[skip] login flow "meho approval sign-in level" has other steps than the bootstrap makes; the approval client is not bound to it`
	if !slices.Contains(res.MapperEventsLog, want) {
		t.Errorf("events miss the line %q: %v", want, res.MapperEventsLog)
	}
	if got := approvalFlowStepLines(fake); !slices.Equal(got, append(slices.Clone(wantApprovalFlowStepLines), "0 auth-cookie ALTERNATIVE")) {
		t.Errorf("the flow was changed: %v", got)
	}
}

// The realm gets the name of the approval level next to the names it
// has (#6281); a second run changes nothing.
func TestBootstrap_NamesTheApprovalLevelAndKeepsOtherLevels(t *testing.T) {
	fake := newFakeKeycloak()
	fake.setRealmAttr(levelMapAttribute, `{"meho-touch":3}`)
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	var levels map[string]int
	raw, _ := fake.realmAttr(levelMapAttribute)
	if err := json.Unmarshal([]byte(raw), &levels); err != nil {
		t.Fatalf("acr.loa.map: %v", err)
	}
	if !maps.Equal(levels, map[string]int{"meho-touch": 3, "meho-approve": 2}) {
		t.Errorf("acr.loa.map = %v, want meho-touch 3 and meho-approve 2", levels)
	}
	if _, ok := fake.realmAttr("frontendUrl"); !ok {
		t.Error("the other realm attributes were dropped")
	}
	puts := fake.calls["PUT /realm"]
	res, _, err := runBootstrapOnce(t, fake, fullOpts())
	if err != nil {
		t.Fatalf("second Bootstrap: %v", err)
	}
	if fake.calls["PUT /realm"] != puts {
		t.Error("the second run changed the realm")
	}
	if !slices.Contains(res.MapperEventsLog, `[skip] sign-in level "meho-approve" exists`) {
		t.Errorf("events miss the kept level line: %v", res.MapperEventsLog)
	}
}

// A level step that someone changed keeps its settings, and the
// approval client is not bound to the flow.
func TestBootstrap_DoesNotBindAFlowWhoseLevelStepHasOtherSettings(t *testing.T) {
	fake := newFakeKeycloak()
	seedApprovalFlow(fake)
	for _, s := range fake.flows[approvalLevelFlowAlias].Steps {
		if s.Config != "" {
			fake.setStepSettings(s.Config, map[string]string{"loa-condition-level": "2", "loa-max-age": "36000"})
		}
	}
	res, _, err := runBootstrapOnce(t, fake, fullOpts())
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	for _, c := range fake.clients {
		if c.ClientID == "meho-cli-approve" && len(c.AuthenticationFlowBindingOverrides) != 0 {
			t.Errorf("the approval client is bound to %v, want no binding", c.AuthenticationFlowBindingOverrides)
		}
	}
	if !slices.Contains(res.MapperEventsLog, otherStepsEvent()) {
		t.Errorf("events miss the other-steps line: %v", res.MapperEventsLog)
	}
	if got := levelSettingsOf(fake)["loa-max-age"]; got != "36000" {
		t.Errorf("the level step settings were changed: %q", got)
	}
}

// A level step without settings (a run that stopped before them) gets
// them, and the client is bound.
func TestBootstrap_GivesTheLevelStepItsSettings(t *testing.T) {
	fake := newFakeKeycloak()
	flow := seedApprovalFlow(fake)
	for _, s := range fake.flows[approvalLevelFlowAlias].Steps {
		s.Config = ""
	}
	if _, _, err := runBootstrapOnce(t, fake, fullOpts()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if got := levelSettingsOf(fake); !maps.Equal(got, approvalLevelSettings()) {
		t.Errorf("settings of the level step = %v", got)
	}
	for _, c := range fake.clients {
		if c.ClientID == "meho-cli-approve" && c.AuthenticationFlowBindingOverrides["browser"] != flow.ID {
			t.Errorf("browser flow = %q, want %q", c.AuthenticationFlowBindingOverrides["browser"], flow.ID)
		}
	}
}

// The bootstrap stops before it changes the flow or the levels when
// another name already has the approval level (#6281).
func TestBootstrap_StopsWhenAnotherNameHasTheApprovalLevel(t *testing.T) {
	fake := newFakeKeycloak()
	fake.setRealmAttr(levelMapAttribute, `{"gold":2}`)
	_, _, err := runBootstrapOnce(t, fake, fullOpts())
	if err == nil || !strings.Contains(err.Error(), `the name "gold" already has level 2 in acr.loa.map`) {
		t.Fatalf("Bootstrap error = %v, want the level conflict", err)
	}
	if got, _ := fake.realmAttr(levelMapAttribute); got != `{"gold":2}` {
		t.Errorf("acr.loa.map changed: %q", got)
	}
	if n := fake.calls["POST /authentication/flows"] + fake.calls["POST /authentication/flows..."]; n != 0 {
		t.Errorf("made the flow (%d calls) before the stop", n)
	}
}

// A realm acr.loa.map that is not a JSON object, such as the JSON value
// null, stops the bootstrap before it writes the realm, like the realm
// stage of the backend.
func TestBootstrap_StopsWhenTheRealmLevelMapIsNotAnObject(t *testing.T) {
	for _, raw := range []string{`null`, `[2]`} {
		t.Run(raw, func(t *testing.T) {
			fake := newFakeKeycloak()
			fake.setRealmAttr(levelMapAttribute, raw)
			_, _, err := runBootstrapOnce(t, fake, fullOpts())
			if err == nil || !strings.Contains(err.Error(), "the realm attribute acr.loa.map is not a JSON object") {
				t.Fatalf("Bootstrap error = %v, want the not-a-JSON-object stop", err)
			}
			if got, _ := fake.realmAttr(levelMapAttribute); got != raw {
				t.Errorf("acr.loa.map changed: %q", got)
			}
		})
	}
}

// The bootstrap stops when the approval client has its own acr.loa.map:
// Keycloak would then not use the realm's approval level (#6281). An
// empty map is fine.
func TestBootstrap_StopsWhenTheApprovalClientHasItsOwnLevelMap(t *testing.T) {
	for _, tc := range []struct {
		own     string
		wantErr bool
	}{
		{own: `{"gold":1}`, wantErr: true},
		{own: `{}`, wantErr: false},
	} {
		t.Run(tc.own, func(t *testing.T) {
			fake := newFakeKeycloak()
			old := fullOpts().withDefaults().desiredCLIApproveClient()
			old.ID = "uuid-existing-approve"
			old.Attributes[levelMapAttribute] = tc.own
			fake.clients[old.ID] = old
			_, _, err := runBootstrapOnce(t, fake, fullOpts())
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("Bootstrap: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "the client meho-cli-approve has its own acr.loa.map") {
				t.Fatalf("Bootstrap error = %v, want the client level map stop", err)
			}
			if got, ok := fake.realmAttr(levelMapAttribute); ok {
				t.Errorf("acr.loa.map was set: %q", got)
			}
		})
	}
}
