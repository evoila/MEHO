// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

// Package output formats meho CLI command output. The package
// enforces Goal #11 spec section 5's output discipline contract:
//
//   - Default human-readable: prose summary on stdout, suitable for
//     a human operator's eyes.
//   - --json: a single JSON document on stdout, suitable for `jq`
//     post-processing and for agent / smoke-test consumers (the
//     install.sh dogfooding harness depends on this shape).
//   - Errors: structured with a stable string code, an exit code,
//     and a human or JSON rendering depending on the same --json
//     flag. Errors go to stderr; success output goes to stdout.
//
// The package deliberately stays free of cobra and api dependencies
// so the rendering surface is unit-testable against bytes.Buffer
// without spinning up a cobra command tree.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/evoila/meho/cli/internal/api"
)

// Exit codes per Goal #11 spec section 5. 0 is reserved for success
// (cobra's default behaviour when RunE returns nil); 1 is the
// generic "something went wrong" return main() uses when no
// StructuredError is present. The named codes start at 2 so the
// generic 1 stays distinguishable from a known failure mode.
const (
	// ExitUsage indicates a wrong command line: an unknown flag or
	// the wrong number of arguments. It is the generic 1, so the
	// exit code did not change when these errors started to print.
	ExitUsage = 1
	// ExitAuthExpired indicates the operator's stored token is
	// missing, malformed, or rejected by the backplane (HTTP 401).
	// The remedy is always `meho login`.
	ExitAuthExpired = 2
	// ExitUnreachable indicates the CLI could not reach the
	// backplane at all — DNS failure, connection refused, TLS
	// handshake failure, request timeout. Distinguished from auth
	// failures because the remediation is different (check network,
	// not credentials).
	ExitUnreachable = 3
	// ExitUnexpected indicates the backplane responded but with a
	// shape the CLI couldn't decode, or with a status outside the
	// documented contract. Catches the "something changed on the
	// server side" failure mode without falling back to the generic
	// exit 1.
	ExitUnexpected = 4
	// ExitInsufficientRole indicates the backplane refused the
	// request on RBAC grounds (HTTP 403). The operator authenticated
	// successfully but their tenant role is below the minimum the
	// endpoint requires — `meho status --watch` against the SSE
	// feed needs operator role, read_only is rejected. Distinct
	// from auth_expired because `meho login` won't fix it; the
	// remedy is a tenant-admin role grant.
	//
	// Exit 5 is also overloaded for InsufficientBudget (see
	// ExitInsufficientBudget), since both states are
	// "authenticated, but the action couldn't complete because of
	// a configured limit the operator's tenant_admin must change."
	// The error code in the JSON envelope distinguishes the two.
	ExitInsufficientRole = 5
	// ExitInsufficientBudget indicates the operator's tenant has
	// over-budget operational conventions that exceed the preamble
	// token budget — some conventions will be dropped from agent
	// sessions until the tenant_admin resolves the overflow (raise
	// priority, shorten, or split entries). Surfaced by `meho
	// conventions list` (G7.1-T7 #1094) when the GET
	// /api/v1/conventions response carries non-empty
	// budget_status.dropped_slugs. Shares the integer value with
	// ExitInsufficientRole (both are "tenant_admin must act");
	// callers branch on the error code string, not the integer.
	ExitInsufficientBudget = 5
	// ExitFirstStartFailed indicates `meho status --first-start`
	// got the list and at least one line is red. The fix is on the
	// site (DNS, certificate, clock or a system), not in the CLI.
	ExitFirstStartFailed = 6
)

// Error codes (the "error" field in the JSON error envelope). The
// codes are short, machine-readable strings — the same strings
// jq-style consumers and dashboards filter on. Keep them stable
// across CLI releases.
const (
	// ErrCodeUsage pairs with ExitUsage. The command line was wrong
	// (unknown flag, wrong number of arguments); the detail names
	// the problem and the --help command to run.
	ErrCodeUsage = "usage_error"
	// ErrCodeAuthExpired pairs with ExitAuthExpired. The operator
	// has no usable token; rerunning `meho login` is the remedy.
	ErrCodeAuthExpired = "auth_expired"
	// ErrCodeUnreachable pairs with ExitUnreachable. The backplane
	// could not be contacted; the operator should check network /
	// VPN / DNS.
	ErrCodeUnreachable = "unreachable"
	// ErrCodeUnexpected pairs with ExitUnexpected. The backplane
	// answered but the response shape was outside the contract.
	ErrCodeUnexpected = "unexpected_response"
	// ErrCodeInsufficientRole pairs with ExitInsufficientRole. The
	// operator is authenticated but their tenant role is below the
	// endpoint's minimum (HTTP 403). Remedy: tenant-admin role
	// grant, not a re-login.
	ErrCodeInsufficientRole = "insufficient_role"
	// ErrCodeInsufficientBudget pairs with ExitInsufficientBudget.
	// The operator's tenant has over-budget operational
	// conventions; some will be dropped from agent sessions until
	// the tenant_admin raises a priority, shortens a body, or
	// splits an entry. Surfaced by `meho conventions list` per
	// G7.1-T7 #1094.
	ErrCodeInsufficientBudget = "insufficient_budget"
	// ErrCodeFirstStartFailed pairs with ExitFirstStartFailed. At
	// least one line of the first-start list is red.
	ErrCodeFirstStartFailed = "first_start_failed"
)

// StructuredError is the error shape produced by every meho
// subcommand's RunE. Carries the operator-readable code, the exit
// code main() should propagate, and a free-form detail string.
// Implements the standard error interface so cobra's RunE plumbing
// surfaces the .Error() form to stderr; main() type-asserts to read
// the exit code.
//
// The Detail field is deliberately operator-facing: it explains
// *why* the failure happened in prose. Never embed a JWT, a refresh
// token, or any other credential into Detail — output discipline
// (Goal #11 §5) is mandatory and the sensitive-data discipline test
// (output_test.go) pins it.
type StructuredError struct {
	// Code is the stable machine-readable identifier
	// (auth_expired, unreachable, unexpected_response).
	Code string
	// Detail is the human-friendly prose appended after the code.
	// Safe to include URLs and HTTP statuses; never include tokens.
	Detail string
	// Exit is the process exit code main() will use when this
	// error reaches it. Set via the package-level constants
	// (ExitAuthExpired, ExitUnreachable, ExitUnexpected).
	Exit int
}

// Error renders the structured error for stderr. The format mirrors
// the `gh` and `flux` convention: a short prefix, the code, then
// the detail. cobra prints this verbatim via its SilenceErrors=false
// default, so the result file in `auto-implement-issue` runs
// captures this exact string when a status command fails.
func (e *StructuredError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("meho: %s", e.Code)
	}
	return fmt.Sprintf("meho: %s: %s", e.Code, e.Detail)
}

// ExitCode returns the process exit code main() should propagate.
// Defined as a method so callers (main.go) can type-assert on the
// interface rather than depending on the concrete struct.
func (e *StructuredError) ExitCode() int { return e.Exit }

// ExitCoder is the interface main() type-asserts against. Any error
// returned from a RunE that satisfies ExitCoder gets its exit code
// honoured; anything else falls back to exit 1 (cobra's default for
// non-nil RunE returns).
type ExitCoder interface {
	error
	ExitCode() int
}

// jsonError is the on-the-wire shape emitted when --json is set
// and an error needs to surface. Stable across CLI releases —
// agent consumers (the install.sh smoke test) parse this directly.
type jsonError struct {
	Error    string `json:"error"`
	Detail   string `json:"detail,omitempty"`
	ExitCode int    `json:"exit_code"`
}

// AuthExpired builds the canonical auth_expired StructuredError.
// Detail is operator-facing; pass the underlying cause for context.
func AuthExpired(detail string) *StructuredError {
	return &StructuredError{
		Code:   ErrCodeAuthExpired,
		Detail: detail,
		Exit:   ExitAuthExpired,
	}
}

// Usage builds the canonical usage_error StructuredError for a
// wrong command line.
func Usage(detail string) *StructuredError {
	return &StructuredError{
		Code:   ErrCodeUsage,
		Detail: detail,
		Exit:   ExitUsage,
	}
}

// Unreachable builds the canonical unreachable StructuredError.
func Unreachable(detail string) *StructuredError {
	return &StructuredError{
		Code:   ErrCodeUnreachable,
		Detail: detail,
		Exit:   ExitUnreachable,
	}
}

// Unexpected builds the canonical unexpected_response StructuredError.
func Unexpected(detail string) *StructuredError {
	return &StructuredError{
		Code:   ErrCodeUnexpected,
		Detail: detail,
		Exit:   ExitUnexpected,
	}
}

// InsufficientRole builds the canonical insufficient_role
// StructuredError for HTTP 403 responses. Detail should name the
// minimum required role so the operator can ask the right person
// for the grant.
func InsufficientRole(detail string) *StructuredError {
	return &StructuredError{
		Code:   ErrCodeInsufficientRole,
		Detail: detail,
		Exit:   ExitInsufficientRole,
	}
}

// InsufficientBudget builds the canonical insufficient_budget
// StructuredError for the over-budget preamble case (G7.1-T7 #1094).
// Detail should name the dropped slugs and the tenant's max / estimated
// token counts so the operator (or tenant_admin they alert) can act
// without re-running another command. The same exit code 5 surfaces as
// for insufficient_role; the error code string distinguishes them.
func InsufficientBudget(detail string) *StructuredError {
	return &StructuredError{
		Code:   ErrCodeInsufficientBudget,
		Detail: detail,
		Exit:   ExitInsufficientBudget,
	}
}

// RenderError prints the structured error in the chosen format and
// returns an error that propagates the exit code via ExitCoder.
//
// The human path writes "meho: <code>: <detail>\n" to stderrW and
// returns a silent ExitCoder so cobra's default printer doesn't
// double-render the message. The JSON path writes the
// {"error","detail","exit_code"} envelope to stderrW and likewise
// returns a silent ExitCoder. Both paths leave stdout untouched —
// success output goes to stdout, failure output to stderr, every
// time.
//
// Returning a silent ExitCoder (rather than the raw StructuredError)
// is what makes this function safe to call from a cobra RunE that
// also sets SilenceErrors=true: cobra sees a non-nil error and
// flips to a non-zero return without re-emitting any text.
func RenderError(stderrW io.Writer, err *StructuredError, jsonOut bool) error {
	err = withLoginProfile(withTenantNotChosenHint(err))
	if jsonOut {
		// JSON path: serialise the envelope to stderr ourselves.
		body := jsonError{
			Error:    err.Code,
			Detail:   err.Detail,
			ExitCode: err.Exit,
		}
		// Encoding can fail only on unsupported types, which the
		// jsonError shape doesn't have — but be defensive: a
		// rendering failure is itself an exception that the
		// operator deserves to see.
		blob, mErr := json.Marshal(body)
		if mErr != nil {
			// Fall back to the human path for the renderer's own
			// failure mode so the operator still gets actionable
			// feedback.
			fmt.Fprintf(stderrW, "meho: render error: %v\n", mErr)
			return &silentError{exit: err.Exit}
		}
		// One trailing newline so the JSON document doesn't merge
		// with whatever the parent shell prints next; agents that
		// pipe through jq are happy with the newline.
		fmt.Fprintln(stderrW, string(blob))
		return &silentError{exit: err.Exit}
	}
	// Human path: write the one-line "meho: <code>: <detail>"
	// rendering to stderr ourselves so we don't depend on cobra's
	// default printer (status.go runs with SilenceErrors=true so
	// the JSON envelope on the --json path stays uncontaminated).
	// The detail often carries text from the server; SafeLines shows its
	// control characters as visible escapes and keeps the line breaks.
	fmt.Fprintln(stderrW, SafeLines(err.Error()))
	return &silentError{exit: err.Exit}
}

// silentError wraps an exit code without producing any printer-
// visible message. Used on the --json error path so cobra's
// SilenceErrors-style behaviour kicks in implicitly (we've already
// printed the JSON envelope to stderr) while main() still reads a
// non-zero exit code via the ExitCoder type-assertion.
type silentError struct{ exit int }

func (silentError) Error() string    { return "" }
func (e *silentError) ExitCode() int { return e.exit }

// PrintJSON marshals v to stdoutW as an indented JSON document
// followed by a single trailing newline. Indented because the
// canonical consumer is a human running `meho status --json`; the
// agent consumer (`install.sh`) pipes through `jq` which doesn't
// care about whitespace. Adding `--json --compact` is a v0.2
// enhancement.
func PrintJSON(stdoutW io.Writer, v any) error {
	blob, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("meho: marshal json: %w", err)
	}
	fmt.Fprintln(stdoutW, string(blob))
	return nil
}

// PrintHealth renders a HealthResponse for human consumption.
// Format is a stable key-value summary matching the convention
// `kubectl get`'s `-o wide` columns use: one line for the operator
// identity, indented lines for each subsystem. The exact format is
// part of the v0.1 contract — operators (and the install.sh dump
// log) scrape this; a re-layout in v0.2 would need a deprecation
// path.
//
// All fields are taken from the typed HealthResponse model so we
// surface only what the backplane intended to expose; the JWT
// bearer token (carried in the request, not the response) never
// touches this surface.
func PrintHealth(stdoutW io.Writer, resp *api.HealthResponse) error {
	// Operator identity. The backplane's HealthResponse.Operator
	// model exposes sub + optional name + optional email. We render
	// (name, email) when available; otherwise the sub alone, which
	// is the only field guaranteed by the backplane's JWT contract.
	identity := formatOperatorIdentity(resp.Operator)
	fmt.Fprintf(stdoutW, "Logged in as %s\n", identity)

	// The person's tenants and the role in each (#5239). A login with
	// several tenants that chose none gets only this list, the hint and
	// the DB line: the backplane did no tenant work for it.
	fmt.Fprint(stdoutW, formatTenants(resp.Operator))
	if tenantNotChosen(resp.Operator) {
		fmt.Fprintln(stdoutW, "  No tenant chosen. Choose one with `meho tenants use <name>`.")
		fmt.Fprintf(stdoutW, "  DB:    %s\n", formatDB(resp.Db))
		fmt.Fprint(stdoutW, formatServerTime(resp.ServerTime))
		fmt.Fprintf(stdoutW, "  Approvals: %s\n", approvalsOther)
		return nil
	}

	// Vault subsystem. reachable + read_ok plus optional detail.
	fmt.Fprintf(stdoutW, "  Vault: %s\n", formatVault(resp.Vault))

	// DB subsystem. migrated is a tri-state (true, false, nil/unknown).
	fmt.Fprintf(stdoutW, "  DB:    %s\n", formatDB(resp.Db))

	// The server's time in UTC (#5504). An older backplane sends no
	// field; the line is skipped then.
	fmt.Fprint(stdoutW, formatServerTime(resp.ServerTime))

	// Readiness checks, approval settings and gated features (#4830).
	// An older backplane sends none of these; the lines are skipped
	// then, so the output stays as it was.
	if resp.Readiness != nil {
		fmt.Fprint(stdoutW, formatReadiness(*resp.Readiness))
	}
	if resp.Approvals != nil {
		fmt.Fprintf(stdoutW, "  Approvals: %s\n", formatApprovals(*resp.Approvals, resp.Operator))
	}
	if resp.Features != nil {
		if line := formatFeatures(*resp.Features); line != "" {
			fmt.Fprintf(stdoutW, "  Features: %s\n", line)
		}
	}

	// Connector packages the image carries (#5036). An older backplane
	// sends no field; the line is skipped then.
	if resp.ConnectorPackages != nil {
		fmt.Fprint(stdoutW, FormatConnectorPackages("  ", *resp.ConnectorPackages))
	}

	// Operation settings (#5019): one line when another release wrote the
	// shared operation rows, nothing otherwise. Older backplanes send no
	// field.
	if line := formatOperationCatalog(resp.OperationCatalog); line != "" {
		fmt.Fprintln(stdoutW, line)
	}

	// Agent model spend (#5771): one line when MEHO has no price for the
	// default agent model, nothing otherwise. Older backplanes send no
	// field.
	if line := formatAgentModelSpend(resp.AgentModelSpend); line != "" {
		fmt.Fprintln(stdoutW, line)
	}
	return nil
}

// formatAgentModelSpend renders the one warning line for a default agent
// model that has no price: runs on it cost 0, so the spend limits do not
// count them. Empty when the spend is counted or the field is missing.
func formatAgentModelSpend(s *api.AgentModelSpend) string {
	if s == nil || s.SpendCounted {
		return ""
	}
	return fmt.Sprintf(
		"  Agent model: %s has no price in MEHO, so spend limits do not count its runs",
		s.Model,
	)
}

// formatServerTime renders the server's time line in UTC, to the
// second. Empty when the backplane sends no time.
func formatServerTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return fmt.Sprintf("  Server time: %s\n", t.UTC().Format(time.RFC3339))
}

// tenantNotChosen reports a status answer for a login with several
// tenants that named none (#5239): no current tenant, but a list.
func tenantNotChosen(op api.OperatorIdentity) bool {
	return op.TenantId == nil && op.Tenants != nil && len(*op.Tenants) > 0
}

// formatTenants renders the person's tenants, one per line, with the
// role and a mark on the current one. Empty when the backplane sends
// no list (a login without a tenant list, or an older backplane).
func formatTenants(op api.OperatorIdentity) string {
	if op.Tenants == nil || len(*op.Tenants) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("  Tenants:\n")
	for _, t := range *op.Tenants {
		mark := ""
		if t.Current {
			mark = "  (current)"
		}
		fmt.Fprintf(&b, "    %s  %s%s\n", t.Name, t.TenantRole, mark)
	}
	return b.String()
}

// formatOperationCatalog returns the warning line for operation rows
// written by another release, or "" when this release wrote them, no
// release is recorded yet, or the backplane sends no field.
func formatOperationCatalog(c *api.OperationCatalogStatus) string {
	if c == nil || c.State != "other_release" {
		return ""
	}
	writer := "unknown"
	if c.WrittenByRelease != nil && *c.WrittenByRelease != "" {
		writer = *c.WrittenByRelease
	}
	return fmt.Sprintf(
		"  Operation settings: written by release %s, this server runs %s (see docs/acceptance/rollback.md)",
		writer, c.ThisRelease,
	)
}

// FormatConnectorPackages renders the connector packages an image
// carries (#5036): "Connector packages: none" for the plain public
// image, otherwise a header plus one line per package with its version
// and wheel digest. Every line starts with indent and ends with a
// newline. `meho status` and `meho version` both use it.
func FormatConnectorPackages(indent string, pkgs []api.ConnectorPackage) string {
	if len(pkgs) == 0 {
		return indent + "Connector packages: none\n"
	}
	var b strings.Builder
	b.WriteString(indent + "Connector packages:\n")
	for _, p := range pkgs {
		fmt.Fprintf(&b, "%s  %s %s (%s)\n", indent, p.Name, p.Version, p.WheelDigest)
	}
	return b.String()
}

// formatOperatorIdentity collapses the OperatorIdentity model into a
// single-line operator string. Preference order: email, name, sub.
// The sub is always rendered as a trailing parenthesised hint so
// the operator can match it against IdP audit logs.
func formatOperatorIdentity(op api.OperatorIdentity) string {
	primary := op.Sub
	if op.Email != nil && *op.Email != "" {
		primary = *op.Email
	} else if op.Name != nil && *op.Name != "" {
		primary = *op.Name
	}
	if primary == op.Sub {
		return op.Sub
	}
	return fmt.Sprintf("%s (sub: %s)", primary, op.Sub)
}

// formatVault renders a VaultStatus as "reachable, read ok",
// "reachable, read failed (<detail>)", or "unreachable (<detail>)".
// The exact phrasing matches the issue body's example output.
//
// When the backplane ran no check (checked=false), it prints
// "not checked (<reason>)", for example "not checked (needs the
// operator role)" for a caller below the operator role. An older
// backplane sends no checked field; the line then shows the reachable
// and read state.
func formatVault(v api.VaultStatus) string {
	if line, ok := VaultNotChecked(v); ok {
		return line
	}
	if !v.Reachable {
		return joinDetail("unreachable", v.Detail)
	}
	if !v.ReadOk {
		return joinDetail("reachable, read failed", v.Detail)
	}
	return joinDetail("reachable, read OK", v.Detail)
}

// VaultNotChecked returns "not checked (<reason>)" and true when the
// backplane ran no Vault check (checked=false), for example "not
// checked (needs the operator role)". It returns false when the check
// ran, or when an older backplane sends no checked field.
func VaultNotChecked(v api.VaultStatus) (string, bool) {
	if v.Checked == nil || *v.Checked {
		return "", false
	}
	reason := strings.TrimPrefix(strings.TrimSpace(derefString(v.Detail)), "not checked:")
	reason = strings.TrimSpace(reason)
	return joinDetail("not checked", &reason), true
}

// formatDB renders a DbStatus. Migrated == nil ("unknown") happens
// in the chassis stage before G2.3's migration probe is wired; the
// CLI surfaces that as-is so operators see the difference between
// "probed and failed" and "not probed yet".
//
// Since #4830 the backplane also sends the database's revision and
// the revision this version expects, so an operator can confirm an
// upgrade from this line. A database newer than the running version
// is the normal state after a rollback (the migration runs before the
// deployment rolls and survives a rollback), so it still reads as
// migrated. An older backplane sends neither revision; the line then
// reads as before.
func formatDB(db api.DbStatus) string {
	if db.Migrated == nil {
		return "unknown"
	}
	revision := derefString(db.Revision)
	head := derefString(db.Head)
	if *db.Migrated {
		switch {
		case revision == "":
			return "migrated"
		case head != "" && revision != head:
			return fmt.Sprintf(
				"migrated, revision %s (newer than this version, which expects %s; normal after a rollback)",
				revision, head)
		default:
			return fmt.Sprintf("migrated, revision %s", revision)
		}
	}
	detail := strings.TrimSpace(derefString(db.Detail))
	switch {
	case revision != "" && head != "" && revision != head:
		return fmt.Sprintf("not migrated (database at %s, this version expects %s)", revision, head)
	case revision == "" && head != "" && !strings.HasPrefix(detail, "check_failed"):
		return fmt.Sprintf("not migrated (database has no revision, this version expects %s)", head)
	}
	return joinDetail("not migrated", db.Detail)
}

// formatReadiness renders the readiness checks the backplane's own
// /ready endpoint reports (#4830). One line when everything is ready;
// otherwise a header plus one indented line per failing check with
// its detail, and one line naming the checks that passed.
func formatReadiness(r api.ReadinessStatus) string {
	var checks []api.ReadinessCheck
	if r.Checks != nil {
		checks = *r.Checks
	}
	var okNames []string
	var failing []api.ReadinessCheck
	for _, c := range checks {
		if c.Ok {
			okNames = append(okNames, c.Name)
		} else {
			failing = append(failing, c)
		}
	}
	if r.Ready {
		if len(okNames) == 0 {
			return "  Readiness: ready\n"
		}
		return fmt.Sprintf("  Readiness: ready (%s ok)\n", strings.Join(okNames, ", "))
	}
	if len(checks) == 0 {
		return "  Readiness: not ready (no checks reported)\n"
	}
	var b strings.Builder
	b.WriteString("  Readiness: not ready\n")
	for _, c := range failing {
		fmt.Fprintf(&b, "    %s: %s\n", c.Name, joinDetail("failed", c.Detail))
	}
	if len(okNames) > 0 {
		fmt.Fprintf(&b, "    ok: %s\n", strings.Join(okNames, ", "))
	}
	return b.String()
}

// Role texts of the approvals line. They follow the table "Who may
// approve" in docs-site/guides/approvals-and-break-glass.md.
const (
	approvalsAdmin = "you may approve your own changes " +
		"(a change of rights only with a click in the web console; " +
		"in MEHO's own login realm a change of rights needs a platform admin, " +
		"one you sent with a token needs a second person who is a platform admin, " +
		"and so does one that can change the approval sign-in, " +
		"which never runs alone, also not for a platform admin); " +
		"MEHO refuses a change that resets or sets the password of your own login"
	approvalsOperatorOff = "you may approve changes up to `dangerous`, also your own; " +
		"a `destructive` change, a change of rights and the request of an agent or " +
		"service login with no known person behind it need an Admin or a Platform Admin; " +
		"a stricter policy file can ask for a higher role"
	approvalsOperator = approvalsOperatorOff + "; " +
		"a few operations, for example registering a target, need the Admin role: " +
		"you cannot run them or approve them"
	approvalsReader = "you cannot run changes"
	approvalsOther  = "who may approve depends on your group in the current tenant " +
		"(see Who may approve in the approvals guide)"
)

// RoleFloorExampleEnv is the switch for the Operator text that names an
// operation which needs the Admin role. It is off by default until it is
// measured (#7007); "1" turns it on. Off, the Operator text is as before.
const RoleFloorExampleEnv = "MEHO_STATUS_ROLE_FLOOR_EXAMPLE"

func roleFloorExampleOn() bool { return os.Getenv(RoleFloorExampleEnv) == "1" }

// approvalsPosture says who may approve what, for the caller's role in
// the current tenant. With no current tenant, or a role the CLI does not
// know, it says only what is true for every group.
func approvalsPosture(op api.OperatorIdentity) string {
	role := api.TenantRole("")
	if op.TenantId != nil {
		role = op.TenantRole
	}
	switch {
	case role == api.TenantRoleTenantAdmin:
		return approvalsAdmin
	case role == api.TenantRoleOperator && roleFloorExampleOn():
		return approvalsOperator
	case role == api.TenantRoleOperator:
		return approvalsOperatorOff
	case role == api.TenantRoleReadOnly:
		return approvalsReader
	}
	return approvalsOther
}

// formatApprovals renders the approval settings in force (#4830) in
// plain words: who may approve what for the caller's role, whether a
// decision made on someone else's instruction is allowed, and the state
// of the approval key. A value the CLI does not know is printed as the
// backplane sent it.
func formatApprovals(a api.ApprovalsStatus, op api.OperatorIdentity) string {
	var delegated, custody string
	posture := approvalsPosture(op)
	switch a.DelegatedDecisionPosture {
	case "production_own_hand_only":
		delegated = "decisions on someone else's instruction are refused"
	case "lab_class_delegation_allowed":
		delegated = "decisions on someone else's instruction are allowed"
	default:
		delegated = "delegated decisions " + a.DelegatedDecisionPosture
	}
	switch a.Custody {
	case "configured", "missing", "malformed":
		custody = "approval key " + a.Custody
	default:
		custody = "approval key state " + a.Custody
	}
	return strings.Join([]string{posture, delegated, custody}, "; ")
}

// formatFeatures renders the gated features (#4830): "all configured",
// or the features still missing a setting with the setting names. It
// returns "" for an empty list so the caller prints no line.
func formatFeatures(features []api.FeatureStatus) string {
	if len(features) == 0 {
		return ""
	}
	var missing []string
	for _, f := range features {
		if f.Configured {
			continue
		}
		entry := f.Name
		if f.MissingEnv != nil && len(*f.MissingEnv) > 0 {
			entry += " (needs " + strings.Join(*f.MissingEnv, ", ") + ")"
		}
		missing = append(missing, entry)
	}
	if len(missing) == 0 {
		return "all configured"
	}
	return "not configured: " + strings.Join(missing, ", ")
}

// derefString returns the pointed-to string, or "" for nil.
func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// joinDetail appends "(detail)" to a base label only when detail is
// non-nil and non-empty. Trims surrounding whitespace because some
// backplane detail strings are passed through from upstream errors
// that may carry trailing newlines.
func joinDetail(base string, detail *string) string {
	if detail == nil {
		return base
	}
	trimmed := strings.TrimSpace(*detail)
	if trimmed == "" {
		return base
	}
	return fmt.Sprintf("%s (%s)", base, trimmed)
}
