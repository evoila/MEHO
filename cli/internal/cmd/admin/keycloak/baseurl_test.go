// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package keycloak

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCheckKeycloakBaseURL(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		allowHTTP bool
		wantErr   string // "" → accepted
	}{
		{"https", "https://keycloak.example.com", false, ""},
		{"https with path and port", "https://keycloak.example.com:8443/auth", false, ""},
		{"uppercase scheme", "HTTPS://keycloak.example.com", false, ""},
		{"http remote", "http://keycloak.example.com", false, "must use https://"},
		{"http remote with flag", "http://keycloak.example.com", true, "must use https://"},
		{"http private address with flag", "http://10.0.0.5:8080", true, "must use https://"},
		{"http lookalike host with flag", "http://localhost.example.com", true, "must use https://"},
		{"http loopback without flag", "http://127.0.0.1:8080", false, "--insecure-allow-http"},
		{"http localhost without flag", "http://localhost:8080", false, "--insecure-allow-http"},
		{"http 127.0.0.1 with flag", "http://127.0.0.1:8080", true, ""},
		{"http localhost with flag", "http://LocalHost:8080", true, ""},
		{"http ipv6 loopback with flag", "http://[::1]:8080", true, ""},
		{"other scheme", "ftp://keycloak.example.com", true, "must use https://"},
		{"no scheme", "keycloak.example.com", false, "not a full URL"},
		{"no host", "https://", false, "not a full URL"},
		{"bad URL", "https://%zz", false, "not a full URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkKeycloakBaseURL(tc.raw, tc.allowHTTP)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("want accepted, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// A plain http:// URL to another host stops Bootstrap before anything is
// sent, so the admin password never leaves the machine.
func TestBootstrap_RefusesHTTPBeforeSending(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(srv.Close)
	prev := httpClientOverride
	httpClientOverride = srv.Client()
	t.Cleanup(func() { httpClientOverride = prev })

	opts := fullOpts()
	opts.AdminPassword = "made-up-secret-b097"
	opts.KeycloakBaseURL = "http://keycloak.example.com"
	opts.InsecureAllowHTTP = true
	opts.Out = io.Discard
	_, err := Bootstrap(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "must use https://") {
		t.Fatalf("err = %v, want an https error", err)
	}
	if strings.Contains(err.Error(), "made-up-secret-b097") {
		t.Error("error text carries the admin password")
	}
	if hits.Load() != 0 {
		t.Errorf("Keycloak got %d requests, want 0", hits.Load())
	}
}

// Keycloak (or a proxy) that answers the admin login with a redirect does
// not get the password resent anywhere: Bootstrap stops, and the target
// of the redirect gets no request.
func TestBootstrap_DoesNotFollowRedirects(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var elsewhere atomic.Int32
			var gotBody atomic.Value
			other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				elsewhere.Add(1)
				b, _ := io.ReadAll(r.Body)
				gotBody.Store(string(b))
			}))
			t.Cleanup(other.Close)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+r.URL.Path, status)
			}))
			t.Cleanup(srv.Close)
			prev := httpClientOverride
			httpClientOverride = srv.Client()
			t.Cleanup(func() { httpClientOverride = prev })

			opts := fullOpts()
			opts.AdminPassword = "made-up-secret-b097"
			opts.KeycloakBaseURL = srv.URL
			opts.InsecureAllowHTTP = true
			var out bytes.Buffer
			opts.Out = &out
			_, err := Bootstrap(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), "not following it") {
				t.Fatalf("err = %v, want a refused redirect", err)
			}
			if elsewhere.Load() != 0 {
				t.Errorf("redirect target got %d requests (body %v), want 0",
					elsewhere.Load(), gotBody.Load())
			}
			for _, s := range []string{err.Error(), out.String()} {
				if strings.Contains(s, "made-up-secret-b097") {
					t.Errorf("output carries the admin password: %s", s)
				}
			}
		})
	}
}

// The command refuses a plain http:// URL unless --insecure-allow-http is
// given, and then only for this machine.
func TestBootstrapClientsCmd_HTTPNeedsFlag(t *testing.T) {
	t.Setenv("KEYCLOAK_ADMIN_PASSWORD", "pw") //nolint:gosec // test-only literal
	cases := []struct {
		name    string
		url     string
		extra   []string
		wantErr string
	}{
		{"loopback without flag", "http://127.0.0.1:1", nil, "--insecure-allow-http"},
		{"remote with flag", "http://keycloak.example.com", []string{"--insecure-allow-http"}, "must use https://"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newBootstrapClientsCmd()
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{
				"--keycloak-base-url", tc.url,
				"--realm", "example",
				"--admin-username", "admin",
				"--mcp-resource-uri", "https://meho.example.com/mcp",
				"--skip-user-provisioning",
				"--dry-run",
			}, tc.extra...))
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// With the flag, a loopback http:// Keycloak works end to end.
func TestBootstrapClientsCmd_LoopbackHTTPWithFlag(t *testing.T) {
	t.Setenv("KEYCLOAK_ADMIN_PASSWORD", "pw") //nolint:gosec // test-only literal
	srv := httptest.NewServer(newFakeKeycloak().handler())
	t.Cleanup(srv.Close)
	cmd := newBootstrapClientsCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{
		"--keycloak-base-url", srv.URL,
		"--realm", "example",
		"--admin-username", "admin",
		"--mcp-resource-uri", "https://meho.example.com/mcp",
		"--skip-user-provisioning",
		"--insecure-allow-http",
		"--dry-run",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("loopback http with flag: %v", err)
	}
}
