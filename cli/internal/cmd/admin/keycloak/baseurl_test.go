// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package keycloak

import (
	"bytes"
	"context"
	"errors"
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
		{"port but no host", "https://:8443", false, "not a full URL"},
		{"http port but no host", "http://:8080", true, "not a full URL"},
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

// A URL that cannot be used is refused without echoing it, since the
// user part or the query can hold a password or token.
func TestCheckKeycloakBaseURL_BadURLErrorEchoesNoSecret(t *testing.T) {
	for _, raw := range []string{
		"https://admin:made-up-pw-91c2@%zz/?token=made-up-token-4d7e",
		"https://admin:made-up-pw-91c2@/realms?token=made-up-token-4d7e",
		"admin:made-up-pw-91c2@keycloak.example.com?token=made-up-token-4d7e",
		"made-up-pw-91c2",
	} {
		err := checkKeycloakBaseURL(raw, true)
		if err == nil || !strings.Contains(err.Error(), "not a full URL") {
			t.Fatalf("%q: err = %v, want a not-a-full-URL error", raw, err)
		}
		for _, secret := range []string{"made-up-pw-91c2", "made-up-token-4d7e"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%q: error text %q carries %q", raw, err, secret)
			}
		}
	}
}

// A plain http:// URL to another host stops Bootstrap before anything is
// sent, so the admin password never leaves the machine.
func TestBootstrap_RefusesHTTPBeforeSending(t *testing.T) {
	counter := &countingTransport{}
	prev := httpClientOverride
	httpClientOverride = &http.Client{Transport: counter}
	t.Cleanup(func() { httpClientOverride = prev })

	opts := fullOpts()
	opts.AdminPassword = "made-up-admin-password-7f3a"
	opts.KeycloakBaseURL = "http://keycloak.example.com"
	opts.InsecureAllowHTTP = true
	opts.Out = io.Discard
	_, err := Bootstrap(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "must use https://") {
		t.Fatalf("err = %v, want an https error", err)
	}
	if strings.Contains(err.Error(), "made-up-admin-password-7f3a") {
		t.Error("error text carries the admin password")
	}
	if n := counter.calls.Load(); n != 0 {
		t.Errorf("%d requests were sent, want 0", n)
	}
}

// countingTransport counts every request it is handed and sends none.
type countingTransport struct{ calls atomic.Int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("countingTransport sends nothing")
}

// Keycloak (or a proxy) that answers with a redirect, on the admin login
// or on a later admin API call, does not get the password or token resent
// anywhere: Bootstrap stops, the redirect target gets no request, and
// neither the made-up secrets in the Location URL nor the password show
// in any output.
func TestBootstrap_DoesNotFollowRedirects(t *testing.T) {
	const password = "made-up-admin-password-7f3a"
	const locSecret = "made-up-location-secret-7f3a"
	statuses := []int{
		http.StatusMovedPermanently, http.StatusFound,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
	}
	for _, afterLogin := range []bool{false, true} {
		for _, status := range statuses {
			name := http.StatusText(status)
			if afterLogin {
				name += " after login"
			}
			t.Run(name, func(t *testing.T) {
				var elsewhere atomic.Int32
				other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					elsewhere.Add(1)
				}))
				t.Cleanup(other.Close)
				fake := newFakeKeycloak().handler()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					isLogin := r.URL.Path == "/realms/master/protocol/openid-connect/token"
					if afterLogin && isLogin {
						fake(w, r)
						return
					}
					loc := strings.Replace(other.URL, "http://", "http://user:"+locSecret+"@", 1) +
						r.URL.Path + "?token=" + locSecret
					w.Header().Set("Location", loc)
					w.WriteHeader(status)
					_, _ = io.WriteString(w, "body "+locSecret)
				}))
				t.Cleanup(srv.Close)
				prev := httpClientOverride
				httpClientOverride = srv.Client()
				t.Cleanup(func() { httpClientOverride = prev })

				opts := fullOpts()
				opts.AdminPassword = password
				opts.KeycloakBaseURL = srv.URL
				opts.InsecureAllowHTTP = true
				var out, errOut bytes.Buffer
				opts.Out = &out
				opts.Err = &errOut
				_, err := Bootstrap(context.Background(), opts)
				if !errors.Is(err, errRedirect) {
					t.Fatalf("err = %v, want errRedirect", err)
				}
				if n := elsewhere.Load(); n != 0 {
					t.Errorf("redirect target got %d requests, want 0", n)
				}
				for _, s := range []string{err.Error(), out.String(), errOut.String()} {
					for _, secret := range []string{password, locSecret} {
						if strings.Contains(s, secret) {
							t.Errorf("output carries %q: %s", secret, s)
						}
					}
				}
			})
		}
	}
}

// A nil client still gets the no-redirect guard.
func TestWithoutRedirects_NilClient(t *testing.T) {
	c := withoutRedirects(nil)
	if _, ok := c.Transport.(noRedirectTransport); !ok {
		t.Fatalf("transport = %T, want noRedirectTransport", c.Transport)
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
