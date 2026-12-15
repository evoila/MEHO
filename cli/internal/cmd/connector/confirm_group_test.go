// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
)

const confirmGroupPath = "POST /api/v1/connectors/vmware-rest-9.0/groups/vm/confirm-attributes"

func newConfirmGroupTestCmd() (*cobra.Command, *bytes.Buffer, *bytes.Buffer) {
	var out, errBuf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetOut(&out)
	cmd.SetErr(&errBuf)
	return cmd, &out, &errBuf
}

// confirmGroupBackplane answers 200 and keeps the body it got.
func confirmGroupBackplane(t *testing.T, got *[]byte) string {
	t.Helper()
	srv := mockBackplane(t, map[string]mockHandler{
		confirmGroupPath: func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			*got = body
			writeJSON(t, w, 200, api.ConfirmGroupAttributesResponse{
				ConnectorId:           "vmware-rest-9.0",
				GroupKey:              "vm",
				OperationsConfirmed:   3,
				AttributesConfirmedBy: "person-1",
				AttributesConfirmedAt: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC),
			})
		},
	})
	t.Cleanup(srv.Close)
	primeToken(t, srv.URL)
	return srv.URL
}

func TestRunConfirmGroupAsSuggested(t *testing.T) {
	var got []byte
	url := confirmGroupBackplane(t, &got)
	cmd, out, _ := newConfirmGroupTestCmd()

	err := runConfirmGroup(cmd, confirmGroupOptions{
		ConnectorID: "vmware-rest-9.0", GroupKey: "vm", AsSuggested: true, BackplaneOverride: url,
	})
	if err != nil {
		t.Fatalf("runConfirmGroup: %v", err)
	}
	if string(got) != `{"as_suggested":true}` {
		t.Fatalf("body sent: %s", got)
	}
	if !strings.Contains(out.String(), "confirmed 3 operation(s), by person-1 at 2026-11-29 10:00 UTC") {
		t.Fatalf("output: %q", out.String())
	}
}

// The answers of the file go out as they are, so the backplane sees a
// missing attribute and refuses the request.
func TestRunConfirmGroupSendsTheFileAsItIs(t *testing.T) {
	var got []byte
	url := confirmGroupBackplane(t, &got)
	path := filepath.Join(t.TempDir(), "answers.json")
	answers := `[{"op_id":"GET:/vm","effect":"read"}]`
	if err := os.WriteFile(path, []byte(answers), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, _, _ := newConfirmGroupTestCmd()

	err := runConfirmGroup(cmd, confirmGroupOptions{
		ConnectorID: "vmware-rest-9.0", GroupKey: "vm", FilePath: path, BackplaneOverride: url,
	})
	if err != nil {
		t.Fatalf("runConfirmGroup: %v", err)
	}
	var sent map[string][]map[string]any
	if err := json.Unmarshal(got, &sent); err != nil {
		t.Fatalf("decode body %s: %v", got, err)
	}
	if len(sent["operations"]) != 1 || len(sent["operations"][0]) != 2 {
		t.Fatalf("operations sent: %v", sent)
	}
}

func TestRunConfirmGroupNeedsExactlyOneWay(t *testing.T) {
	for _, opts := range []confirmGroupOptions{
		{ConnectorID: "c", GroupKey: "g"},
		{ConnectorID: "c", GroupKey: "g", AsSuggested: true, FilePath: "answers.json"},
	} {
		cmd, _, errBuf := newConfirmGroupTestCmd()
		if err := runConfirmGroup(cmd, opts); err == nil {
			t.Fatalf("expected an error for %+v", opts)
		}
		if !strings.Contains(errBuf.String(), "exactly one of --as-suggested or --file") {
			t.Fatalf("stderr: %q", errBuf.String())
		}
	}
}

func TestRunConfirmGroupRefusesAFileThatIsNoList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "answers.json")
	if err := os.WriteFile(path, []byte(`{"op_id":"GET:/vm"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, _, errBuf := newConfirmGroupTestCmd()
	if err := runConfirmGroup(cmd, confirmGroupOptions{ConnectorID: "c", GroupKey: "g", FilePath: path}); err == nil {
		t.Fatal("expected an error for a file that is no list")
	}
	if !strings.Contains(errBuf.String(), "JSON list") {
		t.Fatalf("stderr: %q", errBuf.String())
	}
}

func TestRunConfirmGroupShowsTheRefusal(t *testing.T) {
	srv := mockBackplane(t, map[string]mockHandler{
		confirmGroupPath: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, 400, map[string]string{"detail": "operation 'DELETE:/vm' of this group has no answer."})
		},
	})
	defer srv.Close()
	primeToken(t, srv.URL)
	cmd, _, errBuf := newConfirmGroupTestCmd()

	err := runConfirmGroup(cmd, confirmGroupOptions{
		ConnectorID: "vmware-rest-9.0", GroupKey: "vm", AsSuggested: true, BackplaneOverride: srv.URL,
	})
	if err == nil {
		t.Fatal("expected an error for HTTP 400")
	}
	if !strings.Contains(errBuf.String(), "DELETE:/vm") {
		t.Fatalf("stderr: %q", errBuf.String())
	}
}

func TestRunConfirmGroupShowsTheRefusalForUnknownDeleteAnswers(t *testing.T) {
	refusal := "MEHO does not know whether 2 operations delete, because they were imported " +
		"before MEHO stored the import's delete decision: POST:/vm, PUT:/vm/{id}. Import the " +
		"API file again, then confirm the group as suggested, or send explicit answers for " +
		"the group. Nothing was stored."
	srv := mockBackplane(t, map[string]mockHandler{
		confirmGroupPath: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, 400, map[string]string{"detail": refusal})
		},
	})
	defer srv.Close()
	primeToken(t, srv.URL)
	cmd, _, errBuf := newConfirmGroupTestCmd()

	err := runConfirmGroup(cmd, confirmGroupOptions{
		ConnectorID: "vmware-rest-9.0", GroupKey: "vm", AsSuggested: true, BackplaneOverride: srv.URL,
	})
	if err == nil {
		t.Fatal("expected an error for HTTP 400")
	}
	for _, want := range []string{"2 operations", "POST:/vm", "PUT:/vm/{id}", "Import the API file again"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Fatalf("stderr has no %q: %q", want, errBuf.String())
		}
	}
}

func TestConfirmGroupHelpSaysTheDeleteRuleFirst(t *testing.T) {
	help := strings.Join(strings.Fields(newConfirmGroupCmd().Long), " ")
	deleteRule := strings.Index(help,
		"An operation that the import says deletes is stored as a change that deletes "+
			"and cannot be undone, whatever its method")
	verbs := strings.Index(help, "GET and HEAD read")
	if deleteRule < 0 || verbs < 0 || deleteRule > verbs {
		t.Errorf("confirm-group help does not say the delete rule before the methods:\n%s", help)
	}
}

// confirmGroupTwinBackplane fakes a backplane where the connector id
// matches both a built-in copy and a tenant copy: no ?prefer= gives the
// 409 that names both, and a named copy is confirmed. It keeps every
// prefer value it saw, so a test can also prove that no request went out.
func confirmGroupTwinBackplane(t *testing.T, seen *[]string) string {
	t.Helper()
	srv := mockBackplane(t, map[string]mockHandler{
		confirmGroupPath: func(w http.ResponseWriter, r *http.Request) {
			prefer := r.URL.Query().Get("prefer")
			*seen = append(*seen, prefer)
			if prefer == "" {
				writeJSON(t, w, 409, scopeAmbiguousBody())
				return
			}
			writeJSON(t, w, 200, api.ConfirmGroupAttributesResponse{
				ConnectorId:           preferTestConnector,
				GroupKey:              "vm",
				OperationsConfirmed:   3,
				AttributesConfirmedBy: "person-1",
				AttributesConfirmedAt: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC),
			})
		},
	})
	t.Cleanup(srv.Close)
	primeToken(t, srv.URL)
	return srv.URL
}

func TestRunConfirmGroupSendsPrefer(t *testing.T) {
	for _, prefer := range []string{"tenant", "builtin", "legacy"} {
		t.Run(prefer, func(t *testing.T) {
			var seen []string
			url := confirmGroupTwinBackplane(t, &seen)
			cmd, out, _ := newConfirmGroupTestCmd()

			err := runConfirmGroup(cmd, confirmGroupOptions{
				ConnectorID: preferTestConnector, GroupKey: "vm", AsSuggested: true,
				Prefer: prefer, BackplaneOverride: url,
			})
			if err != nil {
				t.Fatalf("runConfirmGroup --prefer %s: %v", prefer, err)
			}
			if len(seen) != 1 || seen[0] != prefer {
				t.Fatalf("prefer sent to backplane: got %v, want [%s]", seen, prefer)
			}
			if !strings.Contains(out.String(), "confirmed 3 operation(s)") {
				t.Fatalf("output: %q", out.String())
			}
		})
	}
}

// Without --prefer the command sends no prefer, and the 409 of two
// matching copies tells the operator to run it again with --prefer.
func TestRunConfirmGroupWithoutPreferShowsTheTwoCopies(t *testing.T) {
	var seen []string
	url := confirmGroupTwinBackplane(t, &seen)
	cmd, out, errBuf := newConfirmGroupTestCmd()

	err := runConfirmGroup(cmd, confirmGroupOptions{
		ConnectorID: preferTestConnector, GroupKey: "vm", AsSuggested: true, BackplaneOverride: url,
	})
	if err == nil {
		t.Fatal("expected an error for the 409 of two matching copies")
	}
	if len(seen) != 1 || seen[0] != "" {
		t.Fatalf("prefer sent to backplane: got %v, want none", seen)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout should stay empty on error: %q", out.String())
	}
	assertNamesPreferRetry(t, errBuf.String())
}

// A bad --prefer value fails before any request goes out.
func TestRunConfirmGroupRefusesAnUnknownPrefer(t *testing.T) {
	var seen []string
	url := confirmGroupTwinBackplane(t, &seen)
	cmd, _, errBuf := newConfirmGroupTestCmd()

	err := runConfirmGroup(cmd, confirmGroupOptions{
		ConnectorID: preferTestConnector, GroupKey: "vm", AsSuggested: true,
		Prefer: "global", BackplaneOverride: url,
	})
	if err == nil {
		t.Fatal("expected an error for --prefer global")
	}
	if !strings.Contains(errBuf.String(), "--prefer must be one of: tenant, builtin, legacy") {
		t.Fatalf("stderr: %q", errBuf.String())
	}
	if len(seen) != 0 {
		t.Fatalf("no request should reach the backplane; got %v", seen)
	}
}

func TestConfirmGroupRegistersPrefer(t *testing.T) {
	if newConfirmGroupCmd().Flags().Lookup("prefer") == nil {
		t.Fatal("confirm-group: --prefer flag not registered")
	}
}

// confirmGroupCopiesBackplane fakes a backplane whose 409 names the
// given copies when the request names no copy.
func confirmGroupCopiesBackplane(t *testing.T, candidates []map[string]any) string {
	t.Helper()
	srv := mockBackplane(t, map[string]mockHandler{
		confirmGroupPath: func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 409, map[string]any{
				"detail": map[string]any{
					"detail":       "connector_scope_ambiguous",
					"connector_id": preferTestConnector,
					"candidates":   candidates,
					"message":      "connector 'vmware-rest-9.0' is ambiguous",
				},
			})
		},
	})
	t.Cleanup(srv.Close)
	primeToken(t, srv.URL)
	return srv.URL
}

// The 409 text offers --prefer only for a copy the 409 names, and names
// the tenant's old copy under a former product name as one that cannot
// be confirmed.
func TestRunConfirmGroupOffersOnlyTheCopiesThe409Names(t *testing.T) {
	tenantID := "00000000-0000-0000-0000-000000000001"
	install := map[string]any{"product": "vmware", "version": "9.0", "impl_id": "vmware-rest", "tenant_id": nil}
	tenant := map[string]any{"product": "vmware", "version": "9.0", "impl_id": "vmware-rest", "tenant_id": tenantID}
	old := map[string]any{"product": "vsphere", "version": "9.0", "impl_id": "vmware-rest", "tenant_id": tenantID}
	for _, tc := range []struct {
		name       string
		candidates []map[string]any
		want       []string
		notWant    []string
	}{
		{
			name:       "tenant-and-install",
			candidates: []map[string]any{install, tenant},
			want:       []string{"--prefer tenant", "--prefer builtin"},
			notWant:    []string{"vsphere", "cannot be confirmed"},
		},
		{
			name:       "tenant-and-old-copy",
			candidates: []map[string]any{tenant, old},
			want:       []string{"--prefer tenant", `former product name "vsphere" cannot be confirmed`},
			notWant:    []string{"--prefer builtin", "built-in connector"},
		},
		{
			name:       "install-and-old-copy",
			candidates: []map[string]any{install, old},
			want:       []string{"--prefer builtin", `former product name "vsphere" cannot be confirmed`},
			notWant:    []string{"--prefer tenant", "a connector in your tenant"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := confirmGroupCopiesBackplane(t, tc.candidates)
			cmd, _, errBuf := newConfirmGroupTestCmd()

			err := runConfirmGroup(cmd, confirmGroupOptions{
				ConnectorID: preferTestConnector, GroupKey: "vm", AsSuggested: true, BackplaneOverride: url,
			})
			if err == nil {
				t.Fatal("expected an error for the 409 of several copies")
			}
			stderr := errBuf.String()
			for _, want := range append([]string{errCodeScopeAmbiguous, preferTestConnector}, tc.want...) {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr missing %q: %q", want, stderr)
				}
			}
			for _, notWant := range tc.notWant {
				if strings.Contains(stderr, notWant) {
					t.Errorf("stderr should not name %q: %q", notWant, stderr)
				}
			}
		})
	}
}
