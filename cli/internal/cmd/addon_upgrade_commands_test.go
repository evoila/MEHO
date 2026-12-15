// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
)

// The texts that tell an admin how to change the operations choice of a paired add-on. Every
// `meho ...` command line in them must run through the real command tree.
const (
	addonUpgradeRow   = "../../../docs/upgrade-rows/v0.50.0/addon-pairing-operations-choice.md"
	addonGuide        = "../../../docs-site/guides/add-ons.md"
	addonGuideSection = "## Operations access"
)

// addonPlaceholders fills the placeholders of the texts with values the CLI takes.
var addonPlaceholders = strings.NewReplacer(
	"<name>", "automation",
	"<v>", "1",
	"<owner-sub>", "owner-sub-1",
	"<old-sub>", "sa-old",
	"<new-sub>", "sa-new",
	"<op-id>", "vault.kv.read",
	"<connector-id>", "vault-1.x",
	"<reason>", "Restore the grant",
	"<target-id>", "33333333-3333-3333-3333-333333333333",
	"<product>", "vault",
	"<name-pattern>", "lab-*",
	"<expires-at>", "2027-01-01T00:00:00Z",
)

var meHoCodeSpan = regexp.MustCompile("`(meho [^`]+)`")

// addonDocCommands returns every `meho ...` code span of the upgrade row and of the
// "Operations access" part of the add-ons guide.
func addonDocCommands(t *testing.T) []string {
	t.Helper()
	row, err := os.ReadFile(addonUpgradeRow)
	if err != nil {
		t.Fatalf("read the upgrade row: %v", err)
	}
	guide, err := os.ReadFile(addonGuide)
	if err != nil {
		t.Fatalf("read the add-ons guide: %v", err)
	}
	part := string(guide)
	start := strings.Index(part, addonGuideSection)
	if start < 0 {
		t.Fatalf("the add-ons guide has no %q part", addonGuideSection)
	}
	part = part[start+len(addonGuideSection):]
	if end := strings.Index(part, "\n## "); end >= 0 {
		part = part[:end]
	}
	var lines []string
	for _, text := range []string{string(row), part} {
		for _, m := range meHoCodeSpan.FindAllStringSubmatch(text, -1) {
			lines = append(lines, m[1])
		}
	}
	return lines
}

// splitCommand splits a command line into words the way a shell does: single quotes keep
// everything, double quotes keep everything but a backslash escape, and a word with an unquoted
// glob character (* ? [) is expanded against the files of the current folder. A line with an
// unquoted glob character fails the test, also when the folder has no matching file: a saved
// name pattern such as lab-* must reach the CLI as it is.
func splitCommand(t *testing.T, line string) []string {
	t.Helper()
	var words []string
	var cur strings.Builder
	quote := rune(0)
	started, glob, escaped := false, false, false
	flush := func() {
		if !started {
			return
		}
		word := cur.String()
		if glob {
			t.Errorf("%q: the word %q has an unquoted glob character; quote it", line, word)
			if matches, err := filepath.Glob(word); err == nil && len(matches) > 0 {
				words = append(words, matches...)
			} else {
				words = append(words, word)
			}
		} else {
			words = append(words, word)
		}
		cur.Reset()
		started, glob = false, false
	}
	for _, r := range line {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case quote == '"':
			switch r {
			case '"':
				quote = 0
			case '\\':
				escaped = true
			default:
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			started = true
		case r == '\\':
			escaped, started = true, true
		case r == ' ' || r == '\t':
			flush()
		default:
			if r == '*' || r == '?' || r == '[' {
				glob = true
			}
			cur.WriteRune(r)
			started = true
		}
	}
	if quote != 0 || escaped {
		t.Fatalf("an open quote in %q", line)
	}
	flush()
	return words
}

// addonDocBackplane answers each request of the commands with a valid body.
func addonDocBackplane(t *testing.T) *httptest.Server {
	t.Helper()
	at := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	id := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	tenant := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	pairing := api.PairedAddonRead{
		Id: id, TenantId: tenant, Name: "automation", KeycloakClientId: "addon:automation",
		OwnerSub: "owner-sub-1", ContractVersion: 1, AddonContractVersion: 1, AddonMinBackplaneVersion: 1,
		CreatedBySub: "admin", PairedAt: at, UpdatedAt: at,
	}
	grant := api.ServiceGrantRead{
		Id: id, TenantId: tenant, PrincipalSub: "sa-new", OpId: "vault.kv.read", ConnectorId: "vault-1.x",
		Reason: "Restore the grant", CreatedBySub: "admin", CreatedAt: at,
	}
	scope := api.ServiceReadScopeRead{PrincipalSub: "sa-new", SetBySub: "admin", SetAt: at, TenantId: tenant,
		Entries: []api.ReadScopeEntry{}}
	send := func(w http.ResponseWriter, status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if body != nil {
			if err := json.NewEncoder(w).Encode(body); err != nil {
				t.Errorf("encode: %v", err)
			}
		}
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && p == "/api/v1/addons/pairings":
			send(w, http.StatusCreated, api.PairAddonResult{Pairing: pairing, ClientId: "addon:automation",
				ClientSecret: "made-up-" + "value", BackplaneContractVersion: 1, NegotiatedContractVersion: 1,
				Access: "This add-on may use operations."})
		case r.Method == http.MethodGet && p == "/api/v1/addons/pairings":
			send(w, http.StatusOK, api.PairedAddonListResponse{Items: []api.PairedAddonRead{pairing}})
		case r.Method == http.MethodGet && p == "/api/v1/addons/pairings/automation":
			send(w, http.StatusOK, pairing)
		case r.Method == http.MethodDelete && p == "/api/v1/addons/pairings/automation":
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/service-principals/read-scopes/") &&
			(r.Method == http.MethodGet || r.Method == http.MethodPut):
			send(w, http.StatusOK, scope)
		case r.Method == http.MethodGet && p == "/api/v1/service-principals/grants":
			send(w, http.StatusOK, api.ServiceGrantListResponse{Grants: []api.ServiceGrantRead{grant}})
		case r.Method == http.MethodPost && p == "/api/v1/service-principals/grants":
			send(w, http.StatusCreated, grant)
		default:
			t.Errorf("no answer for %s %s", r.Method, p)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// TestAddonDocCommandsRunThroughTheCLI runs every `meho ...` command line of the upgrade row
// of the add-on operations choice and of the "Operations access" part of the add-ons guide,
// with the placeholders filled in, through the real command tree. A line the CLI refuses
// fails the test.
func TestAddonDocCommandsRunThroughTheCLI(t *testing.T) {
	lines := addonDocCommands(t)
	if len(lines) < 10 {
		t.Fatalf("found %d command lines in the texts; expected the whole list", len(lines))
	}
	srv := addonDocBackplane(t)
	defer srv.Close()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if err := os.MkdirAll(filepath.Join(dir, "meho"), 0o700); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	cfg, _ := json.Marshal(map[string]string{"backplane_url": srv.URL})
	if err := os.WriteFile(filepath.Join(dir, "meho", "config.json"), cfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	service, user := auth.KeyForBackplane(srv.URL)
	store, err := auth.NewTokenStore()
	if err != nil {
		t.Fatalf("NewTokenStore: %v", err)
	}
	if err := store.Save(service, user, auth.StoredToken{AccessToken: "test-bearer", BackplaneURL: srv.URL}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
	t.Cleanup(setDynamicRegistrar(func(*cobra.Command) {}))
	// The commands run in a folder that holds files a saved name pattern matches, as a shell would
	// see them.
	work := t.TempDir()
	for _, name := range []string{"lab-one", "lab-two", "vault-x"} {
		if err := os.WriteFile(filepath.Join(work, name), nil, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	t.Chdir(work)
	seenPair := false
	for _, line := range lines {
		words := splitCommand(t, addonPlaceholders.Replace(line))
		if strings.Contains(strings.Join(words, " "), "<") {
			t.Errorf("%q: a placeholder the test does not fill", line)
			continue
		}
		args := words[1:]
		root := newRootCmdFor(args)
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		root.SetOut(stdout)
		root.SetErr(stderr)
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Errorf("%q: the CLI refused it: %v; stderr %q", line, err, stderr.String())
		}
		if len(args) > 1 && args[0] == "addon" && args[1] == "pair" {
			seenPair = true
		}
	}
	if !seenPair {
		t.Error("the texts name no meho addon pair command")
	}
	// The guide skips read-scope set for a login with no read limit: the CLI refuses a scope with
	// no entry.
	args := []string{"service-principals", "read-scope", "set", "sa-new"}
	root := newRootCmdFor(args)
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs(args)
	if err := root.Execute(); err == nil {
		t.Error("read-scope set with no entry: the CLI took it; the guide says it is refused")
	}
}
