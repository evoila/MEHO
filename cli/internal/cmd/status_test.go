// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
	"github.com/evoila/meho/cli/internal/output"
)

// jwtMarker is the load-bearing marker the sensitive-data test
// scans for. The "eyJ" prefix is the base64-URL header every JWT
// emits — if the bearer token ever leaks into output, this
// substring is what will appear.
const jwtMarker = "eyJ.TEST-DUMMY-TOKEN-MARKER.SHOULD-NEVER-APPEAR"

// withTempXDG redirects XDG_CONFIG_HOME / MEHO_KEYRING_DISABLE so
// the test exercises the file-backed token store + config in an
// isolated tmpdir. Returns the tmpdir for direct file inspection.
func withTempXDG(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("MEHO_KEYRING_DISABLE", "1")
	return dir
}

// seedCreds persists a single stored token + config at the
// supplied XDG dir.
func seedCreds(t *testing.T, xdg, backplaneURL string, stored auth.StoredToken) {
	t.Helper()
	store, err := auth.NewFileStore()
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	service, user := auth.KeyForBackplane(backplaneURL)
	if err := store.Save(service, user, stored); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
	if err := auth.SaveConfigAt(filepath.Join(xdg, "meho", "config.json"),
		auth.Config{BackplaneURL: backplaneURL}); err != nil {
		t.Fatalf("SaveConfigAt: %v", err)
	}
}

// fakeBackplane stands up an httptest server that serves the
// `/api/v1/health` endpoint and records every received Authorization
// header for inspection. Returns the URL and a slice the caller
// can read after Execute returns.
func fakeBackplane(t *testing.T, body []byte, status int) (string, *[]string) {
	t.Helper()
	var auths []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if len(body) > 0 {
			_, _ = w.Write(body)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, &auths
}

// runStatus executes a fresh status command against the supplied
// argv. Returns stdout, stderr, and the cobra-returned error.
//
// Constructs the cobra tree directly (newStatusCmd) rather than
// going through newRootCmd so tests don't have to disable the
// startup-time discovery fetch on every invocation.
func runStatus(t *testing.T, argv ...string) (stdout, stderr *bytes.Buffer, err error) {
	t.Helper()
	cmd := newStatusCmd()
	stdout = &bytes.Buffer{}
	stderr = &bytes.Buffer{}
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SetArgs(argv)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	err = cmd.Execute()
	return
}

// healthBody is the canonical happy-path response body.
func healthBody() []byte {
	migrated := true
	detail := "version=42"
	return mustJSON(map[string]any{
		"operator": map[string]any{"sub": "alice-sub", "email": "alice@example.com", "name": "Alice Example"},
		"vault":    map[string]any{"reachable": true, "read_ok": true, "detail": detail},
		"db":       map[string]any{"migrated": migrated},
	})
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestStatus_HumanHappyPath(t *testing.T) {
	xdg := withTempXDG(t)
	url, auths := fakeBackplane(t, healthBody(), http.StatusOK)
	seedCreds(t, xdg, url, auth.StoredToken{
		BackplaneURL: url,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})

	stdout, stderr, err := runStatus(t)
	if err != nil {
		t.Fatalf("status returned error: %v\nstderr:\n%s", err, stderr.String())
	}

	out := stdout.String()
	for _, want := range []string{
		"Logged in as alice@example.com (sub: alice-sub)",
		"Vault: reachable, read OK (version=42)",
		"DB:    migrated",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in stdout:\n%s", want, out)
		}
	}
	// Sensitive-data discipline: the bearer token marker MUST NOT
	// appear in any stdout/stderr.
	if strings.Contains(out, jwtMarker) {
		t.Errorf("JWT marker leaked into stdout:\n%s", out)
	}
	if strings.Contains(stderr.String(), jwtMarker) {
		t.Errorf("JWT marker leaked into stderr:\n%s", stderr.String())
	}
	// The backplane saw the Bearer token verbatim — confirm the
	// editor wired it in.
	if len(*auths) == 0 || (*auths)[0] != "Bearer "+jwtMarker {
		t.Errorf("expected backplane to receive Bearer marker; got %v", *auths)
	}
}

// upgradeHealthBody is a response from a backplane that sends the
// #4830 fields, with the DB line driven by the given db block.
func upgradeHealthBody(db map[string]any) []byte {
	return mustJSON(map[string]any{
		"operator": map[string]any{"sub": "alice-sub", "email": "alice@example.com", "name": "Alice Example"},
		"vault":    map[string]any{"reachable": true, "read_ok": true},
		"db":       db,
		"readiness": map[string]any{
			"ready": true,
			"checks": []map[string]any{
				{"name": "keycloak", "ok": true, "detail": ""},
				{"name": "vault", "ok": true, "detail": ""},
				{"name": "db", "ok": true, "detail": "revision=0115"},
			},
		},
		"approvals": map[string]any{
			"custody":                    "configured",
			"delegated_decision_posture": "production_own_hand_only",
		},
		"features": []map[string]any{
			{"name": "agent_runtime", "configured": false, "missing_env": []string{"KEYCLOAK_ADMIN_CLIENT_ID"}},
			{"name": "mcp", "configured": true, "missing_env": []string{}},
		},
	})
}

// TestStatus_HumanShowsUpgradeDetails pins the DB line for a database
// at the expected revision, behind it and ahead of it, plus the
// readiness, approvals and features lines (#4830).
func TestStatus_HumanShowsUpgradeDetails(t *testing.T) {
	cases := []struct {
		name   string
		db     map[string]any
		dbLine string
	}{
		{
			"at head",
			map[string]any{"migrated": true, "revision": "0115", "head": "0115", "detail": "revision=0115"},
			"DB:    migrated, revision 0115\n",
		},
		{
			"behind",
			map[string]any{"migrated": false, "revision": "0114", "head": "0115", "detail": "current=0114 head=0115"},
			"DB:    not migrated (database at 0114, this version expects 0115)\n",
		},
		{
			"ahead after rollback",
			map[string]any{"migrated": true, "revision": "0116", "head": "0115", "detail": "current=0116 head=0115 db_ahead=true"},
			"DB:    migrated, revision 0116 (newer than this version, which expects 0115; normal after a rollback)\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			xdg := withTempXDG(t)
			url, _ := fakeBackplane(t, upgradeHealthBody(tc.db), http.StatusOK)
			seedCreds(t, xdg, url, auth.StoredToken{
				BackplaneURL: url,
				AccessToken:  jwtMarker,
				Expiry:       time.Now().Add(time.Hour),
			})

			stdout, stderr, err := runStatus(t)
			if err != nil {
				t.Fatalf("status returned error: %v\nstderr:\n%s", err, stderr.String())
			}
			out := stdout.String()
			for _, want := range []string{
				tc.dbLine,
				"Readiness: ready (keycloak, vault, db ok)\n",
				"Approvals: who may approve depends on your group in the current tenant (see Who may approve in the approvals guide); decisions on someone else's instruction are refused; approval key configured\n",
				"Features: not configured: agent_runtime (needs KEYCLOAK_ADMIN_CLIENT_ID)\n",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in stdout:\n%s", want, out)
				}
			}
		})
	}
}

// TestStatus_OldBackplaneBodyPrintsAsBefore: a response without the
// #4830 fields prints the three lines it always printed and nothing
// more.
func TestStatus_OldBackplaneBodyPrintsAsBefore(t *testing.T) {
	xdg := withTempXDG(t)
	url, _ := fakeBackplane(t, healthBody(), http.StatusOK)
	seedCreds(t, xdg, url, auth.StoredToken{
		BackplaneURL: url,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})

	stdout, stderr, err := runStatus(t)
	if err != nil {
		t.Fatalf("status returned error: %v\nstderr:\n%s", err, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "DB:    migrated\n") {
		t.Errorf("expected the plain DB line, got:\n%s", out)
	}
	for _, label := range []string{"Readiness", "Approvals", "Features", "revision"} {
		if strings.Contains(out, label) {
			t.Errorf("an old response must not print %q:\n%s", label, out)
		}
	}
	if strings.Count(out, "\n") != 3 {
		t.Errorf("an old response prints exactly three lines:\n%s", out)
	}
}

// TestStatus_JSONCarriesUpgradeDetails: --json passes the new fields
// through untouched, so agents and scripts can read the revision.
func TestStatus_JSONCarriesUpgradeDetails(t *testing.T) {
	xdg := withTempXDG(t)
	body := upgradeHealthBody(map[string]any{"migrated": true, "revision": "0115", "head": "0115", "detail": "revision=0115"})
	url, _ := fakeBackplane(t, body, http.StatusOK)
	seedCreds(t, xdg, url, auth.StoredToken{
		BackplaneURL: url,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})

	stdout, stderr, err := runStatus(t, "--json")
	if err != nil {
		t.Fatalf("status --json returned error: %v\nstderr:\n%s", err, stderr.String())
	}
	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not one JSON document: %v\n%s", err, stdout.String())
	}
	db, _ := got["db"].(map[string]any)
	if db["revision"] != "0115" || db["head"] != "0115" {
		t.Errorf("db revision/head not passed through: %v", db)
	}
	readiness, _ := got["readiness"].(map[string]any)
	if readiness["ready"] != true {
		t.Errorf("readiness not passed through: %v", readiness)
	}
	approvals, _ := got["approvals"].(map[string]any)
	if approvals["custody"] != "configured" {
		t.Errorf("approvals not passed through: %v", approvals)
	}
	if features, _ := got["features"].([]any); len(features) != 2 {
		t.Errorf("features not passed through: %v", got["features"])
	}
}

func TestStatus_JSONHappyPath(t *testing.T) {
	xdg := withTempXDG(t)
	url, _ := fakeBackplane(t, healthBody(), http.StatusOK)
	seedCreds(t, xdg, url, auth.StoredToken{
		BackplaneURL: url,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})

	stdout, stderr, err := runStatus(t, "--json")
	if err != nil {
		t.Fatalf("status --json returned error: %v\nstderr:\n%s", err, stderr.String())
	}
	// Output must be valid JSON.
	var decoded map[string]any
	body := strings.TrimSpace(stdout.String())
	if jerr := json.Unmarshal([]byte(body), &decoded); jerr != nil {
		t.Fatalf("--json output is not valid JSON: %v\noutput:\n%s", jerr, stdout.String())
	}
	op, ok := decoded["operator"].(map[string]any)
	if !ok {
		t.Fatalf("operator block missing or wrong type: %v", decoded)
	}
	if op["sub"] != "alice-sub" {
		t.Errorf("operator.sub = %v, want alice-sub", op["sub"])
	}
	// Sensitive-data discipline must still hold for --json.
	if strings.Contains(stdout.String(), jwtMarker) {
		t.Errorf("JWT marker leaked into --json stdout:\n%s", stdout.String())
	}
}

func TestStatus_NoCreds_ExitsAuthExpired(t *testing.T) {
	_ = withTempXDG(t) // no seeded creds

	stdout, stderr, err := runStatus(t)
	if err == nil {
		t.Fatal("expected error for no-creds path")
	}
	var coder output.ExitCoder
	if !errors.As(err, &coder) {
		t.Fatalf("expected ExitCoder, got %T", err)
	}
	if coder.ExitCode() != output.ExitAuthExpired {
		t.Errorf("expected exit %d, got %d", output.ExitAuthExpired, coder.ExitCode())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout should be empty on error: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "meho login") {
		t.Errorf("stderr should hint at `meho login`, got: %q", stderr.String())
	}
}

func TestStatus_NoCreds_JSON_EmitsEnvelope(t *testing.T) {
	_ = withTempXDG(t)

	stdout, stderr, err := runStatus(t, "--json")
	if err == nil {
		t.Fatal("expected error for no-creds --json path")
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout should be empty on error: %s", stdout.String())
	}
	// The JSON envelope went to stderr; parse it.
	var envelope map[string]any
	if jerr := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &envelope); jerr != nil {
		t.Fatalf("stderr is not valid JSON envelope: %v\nstderr:\n%s", jerr, stderr.String())
	}
	if envelope["error"] != "auth_expired" {
		t.Errorf("expected error=auth_expired, got %v", envelope["error"])
	}
	if envelope["exit_code"] != float64(output.ExitAuthExpired) {
		t.Errorf("expected exit_code=%d, got %v", output.ExitAuthExpired, envelope["exit_code"])
	}
}

// TestStatus_NoRefreshToken_AppendsKeyringDisableHint pins the #3320
// error-UX: when the stored token carries no refresh_token and the
// backplane rejects the bearer, the auth_expired remediation appends
// the MEHO_KEYRING_DISABLE escape-hatch hint so a dogfooder hitting a
// keyring/file mismatch is pointed at the workaround. Refresh
// short-circuits on the empty refresh_token, so no IdP is needed.
func TestStatus_NoRefreshToken_AppendsKeyringDisableHint(t *testing.T) {
	xdg := withTempXDG(t)
	url, _ := fakeBackplane(t, nil, http.StatusUnauthorized)
	seedCreds(t, xdg, url, auth.StoredToken{
		BackplaneURL: url,
		AccessToken:  jwtMarker,
		// No RefreshToken → refresh returns the no-refresh sentinel.
		Expiry: time.Now().Add(time.Hour),
	})

	_, stderr, err := runStatus(t)
	if err == nil {
		t.Fatal("expected auth_expired error")
	}
	var coder output.ExitCoder
	if !errors.As(err, &coder) || coder.ExitCode() != output.ExitAuthExpired {
		t.Fatalf("expected auth_expired exit (%d), got %v (err=%v)", output.ExitAuthExpired, coder, err)
	}
	if !strings.Contains(stderr.String(), "MEHO_KEYRING_DISABLE=1") {
		t.Errorf("expected keyring/file mismatch hint in stderr; got %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "#3320") {
		t.Errorf("expected #3320 reference in stderr; got %q", stderr.String())
	}
}

// TestStatus_RefreshRejected_ExitsAuthExpiredWithSessionMessage pins the
// #3320 error-UX for a genuinely-expired session: the token carries a
// refresh_token but the IdP rejects the exchange as invalid_grant. The
// command must exit auth_expired (NOT unreachable, which is what the
// pre-fix code returned) and say the session expired. A fake IdP serves
// discovery + a token endpoint that returns invalid_grant.
func TestStatus_RefreshRejected_ExitsAuthExpiredWithSessionMessage(t *testing.T) {
	xdg := withTempXDG(t)

	var idp *httptest.Server
	idpMux := http.NewServeMux()
	idpMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(mustJSON(map[string]any{
			"issuer":                        idp.URL,
			"token_endpoint":                idp.URL + "/token",
			"device_authorization_endpoint": idp.URL + "/device",
		}))
	})
	idpMux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Token is not active"}`))
	})
	idp = httptest.NewServer(idpMux)
	t.Cleanup(idp.Close)

	url, _ := fakeBackplane(t, nil, http.StatusUnauthorized)
	seedCreds(t, xdg, url, auth.StoredToken{
		BackplaneURL: url,
		AccessToken:  jwtMarker,
		RefreshToken: "dead-refresh",
		Issuer:       idp.URL,
		ClientID:     "meho-cli",
		Expiry:       time.Now().Add(-time.Hour),
	})

	_, stderr, err := runStatus(t)
	if err == nil {
		t.Fatal("expected auth_expired error")
	}
	var coder output.ExitCoder
	if !errors.As(err, &coder) || coder.ExitCode() != output.ExitAuthExpired {
		t.Fatalf("expected auth_expired exit (%d), got %v (err=%v)", output.ExitAuthExpired, coder, err)
	}
	if !strings.Contains(stderr.String(), "session expired") {
		t.Errorf("expected 'session expired' in stderr; got %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "meho login") {
		t.Errorf("expected a 'meho login' hint in stderr; got %q", stderr.String())
	}
}

func TestStatus_BackplaneUnreachable_ExitsUnreachable(t *testing.T) {
	xdg := withTempXDG(t)
	// Point the config at an unrouteable URL.
	dead := "http://192.0.2.1:1"
	seedCreds(t, xdg, dead, auth.StoredToken{
		BackplaneURL: dead,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})

	_, _, err := runStatus(t)
	if err == nil {
		t.Fatal("expected unreachable error")
	}
	var coder output.ExitCoder
	if !errors.As(err, &coder) {
		t.Fatalf("expected ExitCoder, got %T", err)
	}
	if coder.ExitCode() != output.ExitUnreachable {
		t.Errorf("expected exit %d, got %d (err=%v)", output.ExitUnreachable, coder.ExitCode(), err)
	}
}

func TestStatus_BackplaneRejects401_ExitsAuthExpired(t *testing.T) {
	xdg := withTempXDG(t)
	url, _ := fakeBackplane(t, []byte(`{"detail":"unauthorized"}`), http.StatusUnauthorized)
	// No refresh token → cannot recover; the 401 path surfaces
	// auth_expired immediately.
	seedCreds(t, xdg, url, auth.StoredToken{
		BackplaneURL: url,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})
	_, stderr, err := runStatus(t)
	if err == nil {
		t.Fatal("expected auth_expired error on 401 with no refresh_token")
	}
	var coder output.ExitCoder
	if !errors.As(err, &coder) {
		t.Fatalf("expected ExitCoder, got %T", err)
	}
	if coder.ExitCode() != output.ExitAuthExpired {
		t.Errorf("expected exit %d, got %d", output.ExitAuthExpired, coder.ExitCode())
	}
	if !strings.Contains(stderr.String(), "meho login") {
		t.Errorf("expected `meho login` hint in stderr, got: %q", stderr.String())
	}
}

func TestStatus_NoTenantClaim_NamesRoleGroupAndGuide(t *testing.T) {
	cases := map[string]string{
		"bare code from an older backplane": `{"detail":"missing_tenant_claim"}`,
		"code with explanation":             `{"detail":"missing_tenant_claim: this login has no tenant."}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			xdg := withTempXDG(t)
			url, _ := fakeBackplane(t, []byte(body), http.StatusUnauthorized)
			seedCreds(t, xdg, url, auth.StoredToken{
				BackplaneURL: url,
				AccessToken:  jwtMarker,
				Expiry:       time.Now().Add(time.Hour),
			})
			_, stderr, err := runStatus(t)
			var coder output.ExitCoder
			if !errors.As(err, &coder) {
				t.Fatalf("expected ExitCoder, got %T (%v)", err, err)
			}
			if coder.ExitCode() != output.ExitAuthExpired {
				t.Errorf("expected exit %d, got %d", output.ExitAuthExpired, coder.ExitCode())
			}
			for _, want := range []string{"missing_tenant_claim", "role group", tenantBootstrapGuideURL} {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("expected %q in stderr, got: %q", want, stderr.String())
				}
			}
			if strings.Contains(stderr.String(), "no refresh_token present") {
				t.Errorf("no-tenant 401 must not be reported as an expired session: %q", stderr.String())
			}
		})
	}
}

func TestStatus_RedactsLeakedBearer(t *testing.T) {
	// Simulate a transport-layer error whose .Error() embeds the
	// bearer string. The CLI's unreachable-path wrapper must scrub
	// the marker before surfacing.
	leaky := errors.New("dial tcp eyJ.LEAKED-MARKER: connection refused")
	redacted := redactedError(leaky)
	if strings.Contains(redacted, "eyJ.LEAKED-MARKER") {
		t.Errorf("redactedError leaked the marker: %q", redacted)
	}
	if !strings.Contains(redacted, "[redacted-token]") {
		t.Errorf("expected [redacted-token] placeholder, got %q", redacted)
	}
}

// TestStatus_BackplaneOverride confirms --backplane bypasses the
// config-file resolution path and that the override URL is what
// gets contacted.
func TestStatus_BackplaneOverride(t *testing.T) {
	xdg := withTempXDG(t)
	// Seed a config pointing at a dead URL...
	deadURL := "http://192.0.2.1:1"
	url, _ := fakeBackplane(t, healthBody(), http.StatusOK)
	seedCreds(t, xdg, deadURL, auth.StoredToken{
		BackplaneURL: deadURL,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})
	// ...also seed a credential for the live URL so the override
	// path has a token to use.
	store, err := auth.NewFileStore()
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	service, user := auth.KeyForBackplane(url)
	if err := store.Save(service, user, auth.StoredToken{
		BackplaneURL: url,
		AccessToken:  jwtMarker + ".OVERRIDE",
		Expiry:       time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	stdout, stderr, err := runStatus(t, "--backplane", url)
	if err != nil {
		t.Fatalf("override path returned error: %v\nstderr:\n%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Logged in as") {
		t.Errorf("expected success output, got:\n%s", stdout.String())
	}
}

// guarantee XDG_CONFIG_HOME isn't leaking out of one test into
// another even when the process aborts mid-test.
func TestMain(m *testing.M) {
	// Belt-and-braces: make sure the process default for
	// XDG_CONFIG_HOME doesn't accidentally pick up some prior
	// test's tmpdir on a flake. t.Setenv resets per-test; this is
	// just defense-in-depth in case a panic prevents cleanup.
	_ = os.Unsetenv("XDG_CONFIG_HOME")
	os.Exit(m.Run())
}

// firstStartServer serves GET /api/v1/first-start, records the
// Authorization header of each call and stores a login for its URL.
func firstStartServer(t *testing.T, body []byte, status int) (string, *[]string) {
	t.Helper()
	xdg := withTempXDG(t)
	var auths []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/first-start", func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	seedCreds(t, xdg, srv.URL, auth.StoredToken{
		BackplaneURL: srv.URL,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})
	return srv.URL, &auths
}

func TestStatus_FirstStart_AllGreen(t *testing.T) {
	url, auths := firstStartServer(t, mustJSON(map[string]any{
		"ok": true,
		"checks": []map[string]any{
			{"name": "dns", "status": "ok", "message": "The host name meho.example.com resolves."},
			{"name": "certificate", "status": "skipped", "message": "BACKPLANE_URL uses http."},
		},
	}), http.StatusOK)

	stdout, stderr, err := runStatus(t, "--first-start", "--backplane", url)
	if err != nil {
		t.Fatalf("unexpected error: %v\nstderr:\n%s", err, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"GREEN   dns",
		"The host name meho.example.com resolves.",
		"SKIPPED certificate",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in stdout:\n%s", want, out)
		}
	}
	if len(*auths) != 1 || (*auths)[0] != "Bearer "+jwtMarker {
		t.Errorf("first-start must be called once with the stored login, got %v", *auths)
	}
	if strings.Contains(out+stderr.String(), jwtMarker) {
		t.Errorf("the token must not be printed")
	}
}

func TestStatus_FirstStart_WithoutLoginNamesTheLogin(t *testing.T) {
	withTempXDG(t)
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
	}))
	t.Cleanup(srv.Close)

	_, stderr, err := runStatus(t, "--first-start", "--backplane", srv.URL)
	var coder output.ExitCoder
	if !errors.As(err, &coder) || coder.ExitCode() != output.ExitAuthExpired {
		t.Fatalf("want exit %d, got %v", output.ExitAuthExpired, err)
	}
	for _, want := range []string{"meho login " + srv.URL, srv.URL + "/ui/first-start"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("missing %q in stderr:\n%s", want, stderr.String())
		}
	}
	if calls != 0 {
		t.Errorf("without a login the command must not call the backplane, got %d calls", calls)
	}
}

func TestStatus_FirstStart_RoleTooLowExitsFive(t *testing.T) {
	url, _ := firstStartServer(t, []byte(`{"detail":"first_start_needs_admin"}`), http.StatusForbidden)
	_, _, err := runStatus(t, "--first-start", "--backplane", url)
	var coder output.ExitCoder
	if !errors.As(err, &coder) || coder.ExitCode() != output.ExitInsufficientRole {
		t.Fatalf("want exit %d, got %v", output.ExitInsufficientRole, err)
	}
}

func TestStatus_FirstStart_RedLineExitsSix(t *testing.T) {
	url, _ := firstStartServer(t, mustJSON(map[string]any{
		"ok": false,
		"checks": []map[string]any{
			{"name": "clock", "status": "fail", "message": "The clock of MEHO is 300 seconds away from the clock of Keycloak."},
		},
	}), http.StatusOK)

	stdout, _, err := runStatus(t, "--first-start", "--backplane", url)
	var coder output.ExitCoder
	if !errors.As(err, &coder) || coder.ExitCode() != output.ExitFirstStartFailed {
		t.Fatalf("want exit %d, got %v", output.ExitFirstStartFailed, err)
	}
	if !strings.Contains(stdout.String(), "RED     clock") {
		t.Errorf("missing red clock line:\n%s", stdout.String())
	}
}

func TestStatus_FirstStart_JSONIsTheSameList(t *testing.T) {
	url, _ := firstStartServer(t, mustJSON(map[string]any{
		"ok":     true,
		"checks": []map[string]any{{"name": "dns", "status": "ok", "message": "fine"}},
	}), http.StatusOK)

	stdout, _, err := runStatus(t, "--first-start", "--json", "--backplane", url)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var got api.FirstStartResponse
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
	}
	if !got.Ok || len(got.Checks) != 1 || got.Checks[0].Name != "dns" {
		t.Errorf("unexpected list: %+v", got)
	}
}

func TestStatus_FirstStart_OldBackplaneAndBadBody(t *testing.T) {
	for name, tc := range map[string]struct {
		body   []byte
		status int
	}{
		"not found": {[]byte(`{"detail":"Not Found"}`), http.StatusNotFound},
		"bad body":  {[]byte(`not json`), http.StatusOK},
	} {
		url, _ := firstStartServer(t, tc.body, tc.status)
		_, _, err := runStatus(t, "--first-start", "--backplane", url)
		var coder output.ExitCoder
		if !errors.As(err, &coder) || coder.ExitCode() != output.ExitUnexpected {
			t.Errorf("%s: want exit %d, got %v", name, output.ExitUnexpected, err)
		}
	}
}

func TestStatus_FirstStart_UnreachableAndWatchConflict(t *testing.T) {
	xdg := withTempXDG(t)
	const deadURL = "http://127.0.0.1:1"
	seedCreds(t, xdg, deadURL, auth.StoredToken{
		BackplaneURL: deadURL,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})
	_, _, err := runStatus(t, "--first-start", "--backplane", deadURL)
	var coder output.ExitCoder
	if !errors.As(err, &coder) || coder.ExitCode() != output.ExitUnreachable {
		t.Errorf("want exit %d, got %v", output.ExitUnreachable, err)
	}
	_, _, err = runStatus(t, "--first-start", "--watch", "--backplane", deadURL)
	if !errors.As(err, &coder) || coder.ExitCode() != output.ExitUsage {
		t.Errorf("want exit %d, got %v", output.ExitUsage, err)
	}
}
