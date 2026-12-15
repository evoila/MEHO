// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package pfsense

import (
	"fmt"
	"io"
	"sort"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/output"
)

// newConfigCmd returns the `meho pfsense config` parent with one
// sub-verb: `show` (pfsense.config.show).
func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "config",
		Short:        "pfSense config sub-verbs (show)",
		SilenceUsage: true,
	}
	cmd.AddCommand(newConfigShowCmd())
	return cmd
}

// newConfigShowCmd returns the `meho pfsense config show` command.
//
// Maps to op_id `pfsense.config.show`. Reads `/cf/conf/config.xml`
// over SSH and returns the XML content with known secret fields and known
// secret shapes replaced by ***REDACTED***, its character length and
// redacted_count. Free-text fields can still hold secrets that someone
// typed in. So with the shipped policy a call waits for a person, unless
// a standing grant or a run approval that a person gave for this
// operation covers it. --section asks for one top-level element.
// For structured gateway data, prefer `meho pfsense network gateway`.
func newConfigShowCmd() *cobra.Command {
	var (
		targetName        string
		section           string
		jsonOut           bool
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "show",
		Short: "Return the pfSense configuration as XML with known secrets removed (/cf/conf/config.xml)",
		Long: "show dispatches pfsense.config.show and returns the\n" +
			"config.xml content and its character length. Known secret\n" +
			"fields and known secret shapes (password hashes, private\n" +
			"keys, VPN keys, pre-shared keys, service passwords, API keys)\n" +
			"are replaced by ***REDACTED***, so the output is not a\n" +
			"restorable backup. Free-text fields (descriptions, notes,\n" +
			"cron or shell commands, custom config text, URLs) can still\n" +
			"hold secrets that someone typed in. So with the shipped\n" +
			"policy a call waits for a person, unless a standing grant or\n" +
			"a run approval that a person gave for this operation covers\n" +
			"it. A call that waits answers awaiting_approval with the id\n" +
			"of the approval request. The read runs after the approval,\n" +
			"and `meho approvals result <id>` shows its result.\n" +
			"Use when the operator needs to inspect the pfSense\n" +
			"configuration. For structured gateway data, prefer:\n" +
			"  meho pfsense network gateway\n\n" +
			"MEHO keeps no result handle for this answer, so it must fit\n" +
			"one answer; an approved request keeps its answer. A\n" +
			"configuration that is too large comes back with no XML and\n" +
			"with the list of its top-level elements and their lengths.\n" +
			"Read one of them with --section <name>. An empty --section\n" +
			"is refused, and no call is sent.\n\n" +
			"The human render prints the first 40 lines of the XML and\n" +
			"the total length. --json emits the full OperationResult\n" +
			"envelope including the config_xml string and redacted_count.\n\n" +
			"Exit codes: 0=ok or waits for approval, 1=error/denied,\n" +
			"2=auth_expired, 3=unreachable, 4=unexpected.",
		Example: "  meho pfsense config show --target fw-01\n" +
			"  meho pfsense config show --target fw-01 --section filter\n\n" +
			"  # Write the XML to a file when the call waits for a person:\n" +
			"  id=$(meho pfsense config show --target fw-01 --json | jq -r .extras.approval_request_id)\n" +
			"  # A person approves the request. Then wait until the result is stored:\n" +
			"  until meho approvals result \"$id\" --json | jq -e '.result != null or (.status != \"pending\" and .status != \"approved\")' >/dev/null; do sleep 5; done\n" +
			"  # Write to a temporary file that only you can read. It replaces\n" +
			"  # config.xml only when jq found the XML:\n" +
			"  out=config.xml; tmp=$(mktemp \"$out.XXXXXX\")\n" +
			"  if meho approvals result \"$id\" --json | jq -er .result.result.config_xml > \"$tmp\"; then mv \"$tmp\" \"$out\"; else rm -f \"$tmp\"; fi",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// An empty name would ask for the whole configuration.
			if cmd.Flags().Changed("section") && section == "" {
				return output.RenderError(cmd.ErrOrStderr(),
					output.Unexpected("--section needs the name of one top-level element, "+
						"for example filter; leave the flag out to read the whole configuration"),
					jsonOut,
				)
			}
			return runConfigShow(cmd, targetName, section, jsonOut, backplaneOverride)
		},
	}
	cmd.Flags().StringVar(&targetName, "target", "",
		"target slug to dispatch against (required)")
	cmd.Flags().StringVar(&section, "section", "",
		"return only this top-level element of the configuration, for example filter")
	cmd.Flags().BoolVar(&jsonOut, "json", false,
		"emit the full OperationResult envelope as JSON")
	cmd.Flags().StringVar(&backplaneOverride, "backplane", "",
		"backplane URL (defaults to the URL from the most recent `meho login`)")
	return cmd
}

// configShowParams builds the params of pfsense.config.show: none for
// the whole configuration, or the one section the caller named.
func configShowParams(section string) map[string]any {
	if section == "" {
		return nil
	}
	return map[string]any{"section": section}
}

func runConfigShow(
	cmd *cobra.Command,
	targetName string,
	section string,
	jsonOut bool,
	backplaneOverride string,
) error {
	backplaneURL, err := resolveBackplane(backplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), classifyBackplaneError(err), jsonOut)
	}
	r, err := dispatchOp(cmd.Context(), backplaneURL, "pfsense.config.show", targetName,
		configShowParams(section))
	if err != nil {
		return renderRequestError(cmd, backplaneURL, err, jsonOut)
	}
	return renderCallResult(cmd, "pfsense.config.show", r, jsonOut, printConfigShow)
}

func printConfigShow(w io.Writer, r *CallResult) {
	fmt.Fprintf(w, "%s pfsense.config.show — status=%s (%.0fms)\n",
		ConnectorID, r.Status, r.DurationMs)
	if r.Status != "ok" {
		printErrorTrailer(w, r)
		return
	}
	cfg, err := decodeFlatResult(r.Result)
	if err != nil || cfg == nil {
		fallbackResultRender(w, r)
		return
	}
	length := 0
	if l, ok := cfg["length"].(float64); ok {
		length = int(l)
	}
	fmt.Fprintf(w, "  length: %d chars\n", length)

	xmlContent, _ := cfg["config_xml"].(string)
	if xmlContent == "" {
		if errStr, ok := cfg["error"].(string); ok && errStr != "" {
			fmt.Fprintf(w, "  error: %s\n", errStr)
		}
		printConfigSections(w, cfg)
		return
	}
	// Print first 40 lines of XML for the human reader; --json for full content.
	lines := splitLines(xmlContent)
	limit := len(lines)
	if limit > 40 {
		limit = 40
	}
	for _, line := range lines[:limit] {
		fmt.Fprintln(w, "  "+line)
	}
	if len(lines) > 40 {
		fmt.Fprintf(w, "  … (%d more lines — use --json to inspect full XML)\n",
			len(lines)-40)
	}
}

// printConfigSections renders an answer that holds no XML because it is
// too large for one answer: the note, then each top-level element with
// its length, sorted by name.
func printConfigSections(w io.Writer, cfg map[string]any) {
	if note, ok := cfg["note"].(string); ok && note != "" {
		fmt.Fprintf(w, "  note: %s\n", output.SafeLines(note))
	}
	sections, ok := cfg["sections"].(map[string]any)
	if !ok || len(sections) == 0 {
		return
	}
	names := make([]string, 0, len(sections))
	for name := range sections {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Fprintln(w, "  sections (read one with --section <name>):")
	for _, name := range names {
		length, _ := sections[name].(float64)
		fmt.Fprintf(w, "    %s  %d chars\n", output.SafeText(name), int(length))
	}
}

// splitLines splits a string by newlines without the overhead of bufio.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	out := make([]string, 0, 32)
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
