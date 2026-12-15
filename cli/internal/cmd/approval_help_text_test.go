// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package cmd

import (
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/evoila/meho/cli/internal/dispatch"
)

// secondPersonClaim matches a text that says a second person must
// approve a call. That is not true for every caller: a MEHO-Admin may
// approve the own call at every risk level. So a help text or a message
// that every caller sees says only that the call waits for approval.
var secondPersonClaim = regexp.MustCompile(
	`(?i)second person(?:'s)? (?:must approve|approves|approved|approval|to approve)` +
		`|(?:until|for|by|of|needs?) a second person`)

// TestNoHelpTextSaysASecondPersonMustApprove walks every command of the
// CLI and fails when its help text, or the help of one of its flags,
// says a second person must approve.
func TestNoHelpTextSaysASecondPersonMustApprove(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		texts := map[string]string{"Short": c.Short, "Long": c.Long, "Example": c.Example}
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			texts["flag --"+f.Name] = f.Usage
		})
		for field, text := range texts {
			flat := strings.Join(strings.Fields(text), " ")
			if m := secondPersonClaim.FindString(flat); m != "" {
				t.Errorf("%q %s says %q; an admin may approve the own call, "+
					"so say only that it waits for approval", c.CommandPath(), field, m)
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(NewRootCmdForDocs())
}

// TestParkedHintsSayNoSecondPerson checks the lines the CLI prints for a
// call that waits for approval.
func TestParkedHintsSayNoSecondPerson(t *testing.T) {
	for name, text := range map[string]string{
		"RequesterRunsHint": dispatch.RequesterRunsHint,
		"ParkedHint":        dispatch.ParkedHint,
	} {
		if m := secondPersonClaim.FindString(text); m != "" {
			t.Errorf("%s says %q", name, m)
		}
	}
}

// TestSecondPersonClaimMatchesTheOldTexts keeps the pattern honest: it
// must find the texts this check was written to stop.
func TestSecondPersonClaimMatchesTheOldTexts(t *testing.T) {
	for _, old := range []string{
		"Delete a Keycloak user (destructive, a second person must approve)",
		"The request then waits until a second person approves it.",
		"A read that shows a secret value waits for a second person's approval.",
		"Read the output of an approved run after a second person approved it.",
		"A destructive call needs a second person.",
		"The delete runs when it is approved by a second person.",
		"The call waits for a second person to approve.",
		"Showing the value needs the approval of a second person.",
	} {
		if !secondPersonClaim.MatchString(old) {
			t.Errorf("the pattern misses %q", old)
		}
	}
}
