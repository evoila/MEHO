// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
)

func signInHealth(state api.ApprovalSignInStatusState, detail string) *api.HealthResponse {
	s := &api.ApprovalSignInStatus{State: state, Client: "meho-cli-approve"}
	if detail != "" {
		s.Detail = &detail
	}
	return &api.HealthResponse{Approvals: &api.ApprovalsStatus{SignIn: s}}
}

func TestApprovalSignInCheck(t *testing.T) {
	cases := []struct {
		name       string
		health     *api.HealthResponse
		status     string
		detailHas  string
		hintHas    string
		hintAbsent bool
	}{
		{"ok", signInHealth(api.ApprovalSignInStatusStateOk, ""), doctorOK,
			`signs in through the login flow "meho approval sign-in level"`, "", true},
		{"flow missing", signInHealth(api.ApprovalSignInStatusStateFlowMissing, ""), doctorWarn,
			`no login flow "meho approval sign-in level"`, "keycloak.authflow.ensure_approval_flow", false},
		{"not bound", signInHealth(api.ApprovalSignInStatusStateNotBound, "the client meho-cli-approve has no own browser flow"), doctorWarn,
			"has no own browser flow", "keycloak.authflow.ensure_approval_flow", false},
		{"flow differs", signInHealth(api.ApprovalSignInStatusStateFlowDiffers, "the flow has 5 steps; wanted 4"), doctorWarn,
			"differs from MEHO's: the flow has 5 steps", "the level step's settings", false},
		{"direct grant on", signInHealth(api.ApprovalSignInStatusStateFlowDiffers, "the client meho-cli-approve allows direct grant"), doctorWarn,
			"differs from MEHO's: the client meho-cli-approve allows direct grant", "turns off direct grant and device grant", false},
		{"no right", signInHealth(api.ApprovalSignInStatusStateNotChecked, "no_right_to_read_login_flows"), doctorWarn,
			"could not check the approval sign-in: no_right_to_read_login_flows", "view-realm", false},
		{"unreachable", signInHealth(api.ApprovalSignInStatusStateNotChecked, "keycloak_unreachable"), doctorWarn,
			"keycloak_unreachable", "", true},
		{"unknown state", signInHealth("half_bound", "x"), doctorWarn, `unknown state "half_bound"`, "", true},
		{"older backplane", &api.HealthResponse{}, doctorWarn, "older version", "", true},
		{"no sign_in in the block", &api.HealthResponse{Approvals: &api.ApprovalsStatus{}}, doctorWarn, "older version", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &doctorReport{}
			addApprovalSignInCheck(r, tc.health)
			c := findCheck(t, r, approvalSignInCheckName)
			if c.Layer != layerAuthed || c.Status != tc.status {
				t.Errorf("layer/status = %s/%s, want %s/%s", c.Layer, c.Status, layerAuthed, tc.status)
			}
			if !strings.Contains(c.Detail, tc.detailHas) {
				t.Errorf("detail %q does not contain %q", c.Detail, tc.detailHas)
			}
			if tc.hintAbsent && c.Hint != "" {
				t.Errorf("hint = %q, want none", c.Hint)
			}
			if !strings.Contains(c.Hint, tc.hintHas) {
				t.Errorf("hint %q does not contain %q", c.Hint, tc.hintHas)
			}
			if doctorExitCode(r) != 0 {
				t.Errorf("exit code = %d, want 0: the line is a warning at most", doctorExitCode(r))
			}
		})
	}
}

func TestDoctor_ReportsAnUnboundApprovalSignIn(t *testing.T) {
	xdg := withTempXDG(t)
	stub := &mcpStub{liveStatus: 200, tools: []string{"meho_status"}, listed: []string{"meho_status"},
		signIn: map[string]any{
			"state": "not_bound", "flow": "meho approval sign-in level", "client": "meho-cli-approve",
			"detail": "the client meho-cli-approve has no own browser flow",
		}}
	srv := httptest.NewServer(stub.handler(t))
	defer srv.Close()
	seedCreds(t, xdg, srv.URL, auth.StoredToken{BackplaneURL: srv.URL, AccessToken: jwtMarker, Expiry: time.Now().Add(time.Hour)})

	r := runAuthed(t, srv.URL, onlineDeps(t))
	c := findCheck(t, r, approvalSignInCheckName)
	if c.Status != doctorWarn || !strings.Contains(c.Hint, "keycloak.authflow.ensure_approval_flow") {
		t.Errorf("unbound approval sign-in not reported with the fix: %+v", c)
	}
}

// secondAdminLine runs the doctor against a backplane whose platform admins
// route answers with body (empty: no route) or with the HTTP status code.
func secondAdminLine(t *testing.T, body string, code int) *doctorReport {
	t.Helper()
	xdg := withTempXDG(t)
	stub := &mcpStub{liveStatus: 200, tools: []string{"meho_status"}, listed: []string{"meho_status"},
		platformAdmins: body, platformAdminsStatus: code}
	srv := httptest.NewServer(stub.handler(t))
	t.Cleanup(srv.Close)
	seedCreds(t, xdg, srv.URL, auth.StoredToken{BackplaneURL: srv.URL, AccessToken: jwtMarker, Expiry: time.Now().Add(time.Hour)})
	return runAuthed(t, srv.URL, onlineDeps(t))
}

func TestSecondAdminCheck(t *testing.T) {
	t.Run("no platform admin warns with the full texts", func(t *testing.T) {
		c := findCheck(t, secondAdminLine(t, `{"platform_admins":0}`, 0), secondAdminCheckName)
		if c.Layer != layerAuthed || c.Status != doctorWarn {
			t.Errorf("layer/status = %s/%s, want %s/%s", c.Layer, c.Status, layerAuthed, doctorWarn)
		}
		want := "No platform admin in this tenant: nobody can approve a change of rights " +
			"in MEHO's own login realm."
		if c.Detail != want {
			t.Errorf("detail = %q, want %q", c.Detail, want)
		}
		wantHint := "add a person to the Keycloak group MEHO-Platform-Admins; " +
			"MEHO counts only the platform admins who get the rights from a group"
		if c.Hint != wantHint {
			t.Errorf("hint = %q, want %q", c.Hint, wantHint)
		}
	})
	t.Run("one platform admin is ok with a plain note", func(t *testing.T) {
		r := secondAdminLine(t, `{"platform_admins":1}`, 0)
		c := findCheck(t, r, secondAdminCheckName)
		want := "1 platform admin in this tenant; one is enough to approve changes of rights. " +
			"A second platform admin is good practice, in case the first one loses access."
		if c.Status != doctorOK || c.Detail != want || c.Hint != "" {
			t.Errorf("status/detail/hint = %s/%q/%q, want ok with the note", c.Status, c.Detail, c.Hint)
		}
		if strings.Contains(c.Detail, "other than the person who asked") {
			t.Errorf("detail still names the old rule: %q", c.Detail)
		}
		if doctorExitCode(r) != 0 {
			t.Errorf("exit code = %d, want 0: one platform admin is no warning", doctorExitCode(r))
		}
	})
	t.Run("two platform admins is ok", func(t *testing.T) {
		c := findCheck(t, secondAdminLine(t, `{"platform_admins":2}`, 0), secondAdminCheckName)
		if c.Status != doctorOK || c.Detail != "2 platform admins in this tenant" || c.Hint != "" {
			t.Errorf("status/detail/hint = %s/%q/%q, want ok with 2 platform admins", c.Status, c.Detail, c.Hint)
		}
	})
	t.Run("a caller who is not an admin gets the not checked line", func(t *testing.T) {
		r := secondAdminLine(t, "", http.StatusForbidden)
		c := findCheck(t, r, secondAdminCheckName)
		if c.Status != doctorSkip || c.Detail != "not checked: needs an admin login" {
			t.Errorf("status/detail = %s/%q, want skip with the not checked text", c.Status, c.Detail)
		}
		if doctorExitCode(r) != 0 {
			t.Errorf("exit code = %d, want 0: the line does not fail", doctorExitCode(r))
		}
	})
	for name, body := range map[string]string{
		"count not known": `{"platform_admins":null}`,
		"older backplane": "",
	} {
		t.Run(name+" gives no line", func(t *testing.T) {
			for _, c := range secondAdminLine(t, body, 0).Checks {
				if c.Name == secondAdminCheckName {
					t.Errorf("got a line: %+v", c)
				}
			}
		})
	}
}

// The fix of the approval flow line says who runs keycloak.authflow.ensure_approval_flow
// and who approves it when it waits.
func TestApprovalFlowFixSaysWhoRunsAndApprovesIt(t *testing.T) {
	want := "a platform admin runs the operation keycloak.authflow.ensure_approval_flow " +
		"on the Keycloak target and approves it (the platform admin who asked may approve it); " +
		"with the built-in Keycloak, `helm upgrade` does it too; see " +
		"https://evoila.github.io/meho/install/keycloak-realm/#add-the-approval-flow-to-a-running-realm-through-meho"
	if approvalFlowFix != want {
		t.Errorf("approvalFlowFix = %q, want %q", approvalFlowFix, want)
	}
}
