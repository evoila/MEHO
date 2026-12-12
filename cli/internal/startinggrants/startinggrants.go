// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

// Package startinggrants holds the --grants and --target flags that
// `meho agent-principal register`, `meho agent create` and `meho agent
// edit` share. With them a person picks an agent's first grants when
// they create it, or when an edit points a definition at another agent:
//
//   - none: no grant is written. An agent with no grant runs nothing
//     until an admin adds one.
//   - read-everything: one grant for every operation on every target.
//     Safe calls run at once by default. The policy decides if caution
//     and dangerous calls wait; with the default policy they wait for a
//     person. Destructive calls always wait.
//   - read-targets: one such grant for each target named with --target.
//
// A pick adds grants and never takes one away. To narrow an agent that
// already has a wider grant, revoke that grant (`meho agent grant revoke`).
//
// The CLI never picks for the person. When MEHO needs a pick and the
// flag is missing, the backend answers 422 starting_grants_required and
// the CLI prints the three choices.
package startinggrants

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
)

// The three sets, as the backend names them.
const (
	SetNone           = string(api.StartingGrantSetNone)
	SetReadEverything = string(api.StartingGrantSetReadEverything)
	SetReadTargets    = string(api.StartingGrantSetReadTargets)
)

// Choices is the text the CLI prints when a pick is missing or wrong.
const Choices = "pick the agent's first grants with --grants:\n" +
	"  --grants none                      no grant; an agent with no grant runs nothing until an admin adds one\n" +
	"  --grants read-everything           one grant for every operation on every target: safe calls run at once\n" +
	"                                     by default; the policy decides if caution and dangerous calls wait (with\n" +
	"                                     the default policy they wait for a person); destructive calls always wait\n" +
	"  --grants read-targets --target <name> [--target <name> ...]\n" +
	"                                     one such grant for each target you name\n" +
	"a pick adds grants and never takes one away; to narrow an agent that already has a wider grant, " +
	"revoke that grant (meho agent grant revoke)"

const grantsFlagHelp = "the agent's first grants: none, read-everything or read-targets. " +
	"none: no grant; an agent with no grant runs nothing until an admin adds one. " +
	"read-everything: one grant for every operation on every target: safe calls run at once by default; " +
	"the policy decides if caution and dangerous calls wait (with the default policy they wait for a person); " +
	"destructive calls always wait. " +
	"read-targets: one such grant for each target you name with --target. " +
	"a pick adds grants and never takes one away; to narrow an agent that already has a wider grant, " +
	"revoke that grant (meho agent grant revoke)"

const targetFlagHelp = "a target name for --grants read-targets; repeat the flag for more targets"

// maxPages bounds the grant read after creation (500 grants per page).
const (
	pageSize = 500
	maxPages = 20
)

// Flags holds the values of --grants and --target.
type Flags struct {
	Set     string
	Targets []string
}

// AddFlags adds --grants and --target to cmd.
func AddFlags(cmd *cobra.Command, f *Flags) {
	cmd.Flags().StringVar(&f.Set, "grants", "", grantsFlagHelp)
	cmd.Flags().StringArrayVar(&f.Targets, "target", nil, targetFlagHelp)
}

// Body checks the flags and returns the pick to send. It returns nil
// when --grants was not given: the backend then decides whether it
// needs a pick. A wrong combination is a usage error.
func (f Flags) Body() (*api.StartingGrants, error) {
	set := strings.TrimSpace(f.Set)
	if set == "" {
		if len(f.Targets) > 0 {
			return nil, fmt.Errorf("--target needs --grants read-targets")
		}
		return nil, nil
	}
	switch set {
	case SetNone, SetReadEverything:
		if len(f.Targets) > 0 {
			return nil, fmt.Errorf("--target is only used with --grants read-targets, not with --grants %s", set)
		}
		return &api.StartingGrants{Set: api.StartingGrantSet(set)}, nil
	case SetReadTargets:
		if len(f.Targets) == 0 {
			return nil, fmt.Errorf("--grants read-targets needs at least one --target <name>")
		}
		targets := make([]string, 0, len(f.Targets))
		for _, name := range f.Targets {
			name = strings.TrimSpace(name)
			if name == "" {
				return nil, fmt.Errorf("--target must not be empty")
			}
			targets = append(targets, name)
		}
		return &api.StartingGrants{Set: api.StartingGrantSetReadTargets, Targets: &targets}, nil
	default:
		return nil, fmt.Errorf("unknown --grants value %q; %s", set, Choices)
	}
}

// RequestError turns a 422 answer about the pick to a create into a CLI
// error. It returns nil for any other answer, so the caller's own
// mapping runs.
func RequestError(statusCode int, body []byte) *output.StructuredError {
	return requestError(statusCode, body, "Nothing was created.")
}

// EditRequestError is RequestError for `meho agent edit`.
func EditRequestError(statusCode int, body []byte) *output.StructuredError {
	return requestError(statusCode, body, "Nothing was changed.")
}

func requestError(statusCode int, body []byte, outcome string) *output.StructuredError {
	if statusCode != http.StatusUnprocessableEntity {
		return nil
	}
	var env struct {
		Detail json.RawMessage `json:"detail"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil
	}
	var detail string
	if err := json.Unmarshal(env.Detail, &detail); err != nil {
		return nil
	}
	switch {
	case strings.HasPrefix(detail, "starting_grants_required"):
		return output.Usage("MEHO needs a starting grant pick for this agent. " + outcome + " " + Choices)
	case strings.HasPrefix(detail, "starting_grants_"):
		return output.Usage(detail)
	default:
		return nil
	}
}

// ReadGrants returns the live grants of principalSub, every page. The
// commands call it right after creation to show what the pick wrote.
func ReadGrants(ctx context.Context, authed *api.AuthedClient, principalSub string) ([]api.AgentGrantRead, error) {
	var grants []api.AgentGrantRead
	for page := 0; page < maxPages; page++ {
		sub, limit, offset := principalSub, pageSize, page*pageSize
		params := &api.ListGrantsApiV1AgentsGrantsGetParams{PrincipalSub: &sub, Limit: &limit, Offset: &offset}
		resp, err := authed.ListGrantsApiV1AgentsGrantsGetWithResponse(ctx, params)
		if err == nil && resp.StatusCode() == http.StatusUnauthorized {
			if rerr := authed.Refresh(ctx); rerr != nil {
				return nil, rerr
			}
			resp, err = authed.ListGrantsApiV1AgentsGrantsGetWithResponse(ctx, params)
		}
		if err != nil {
			return nil, err
		}
		if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
			return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode(), strings.TrimSpace(string(resp.Body)))
		}
		grants = append(grants, resp.JSON200.Grants...)
		if len(resp.JSON200.Grants) < pageSize {
			if grants == nil {
				grants = []api.AgentGrantRead{}
			}
			return grants, nil
		}
	}
	return nil, fmt.Errorf("the agent has more than %d grants; run `meho agent grant list --principal %s`",
		pageSize*maxPages, principalSub)
}

// WithGrants returns entry as a JSON object with a "grants" field. When
// the grants could not be read, "grants" is null and "grants_error"
// says why, so a failed read never looks like "no grants".
func WithGrants(entry any, grants []api.AgentGrantRead, readErr error) (map[string]any, error) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if readErr != nil {
		out["grants"] = nil
		out["grants_error"] = readErr.Error()
		return out, nil
	}
	out["grants"] = grants
	return out, nil
}

// PrintGrants writes the agent's grants for the human summary. A failed
// read is said in plain words, never shown as "no grants". outcome is
// what the command did: "created" or "changed".
func PrintGrants(w io.Writer, outcome, principalSub string, grants []api.AgentGrantRead, readErr error) {
	if readErr != nil {
		fmt.Fprintf(w, "the agent was %s, but its grants could not be read: %v\n", outcome, readErr)
		fmt.Fprintf(w, "check them with `meho agent grant list --principal %s`\n", principalSub)
		return
	}
	if len(grants) == 0 {
		fmt.Fprintf(w, "grants of %s: none\n", principalSub)
		return
	}
	fmt.Fprintf(w, "grants of %s:\n", principalSub)
	for _, g := range grants {
		fmt.Fprintf(w, "  %-36s op=%s target=%s verdict=%s\n", g.Id.String(), g.OpPattern, targetLabel(g.TargetScope), g.Verdict)
	}
}

// LiveNote is the sentence the CLI prints above the live grants of an
// agent when MEHO asked for no starting grant pick.
const LiveNote = "This agent already has these grants; no starting grant is needed."

// PrintLiveGrants writes the live grants of the agent from a create or
// edit answer. It writes nothing when the agent has no live grant. A cut
// list says so and names the command that shows them all.
func PrintLiveGrants(w io.Writer, principalSub string, grants []api.LiveGrant, truncated bool) {
	if len(grants) == 0 {
		return
	}
	fmt.Fprintln(w, LiveNote)
	fmt.Fprintf(w, "live grants of %s:\n", principalSub)
	for _, g := range grants {
		target := g.TargetScope
		if g.TargetName != nil && *g.TargetName != "" {
			target = *g.TargetName
		}
		ends := "never"
		if g.ExpiresAt != nil {
			ends = g.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		fmt.Fprintf(w, "  op=%s target=%s verdict=%s ends=%s\n", g.OpPattern, targetLabel(&target), g.Verdict, ends)
	}
	if truncated {
		fmt.Fprintf(w, "the agent has more grants; run `meho agent grant list --principal %s`\n", principalSub)
	}
}

func targetLabel(scope *string) string {
	if scope == nil || *scope == "" || *scope == "*" {
		return "every target"
	}
	return *scope
}
