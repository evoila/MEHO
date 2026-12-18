// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package targets

import (
	"bytes"
	"strings"
	"testing"

	"github.com/evoila/meho/cli/internal/api"
)

// controlText holds an "erase line" sequence, a BEL, the one-byte C1
// form of ESC [ (U+009B) and a right-to-left override (U+202E).
// plainText holds letters outside ASCII. Both are short, so no column
// cuts them.
const (
	controlText = "a\x1b[2Kb\a\u009b\u202e"
	plainText   = "Čačak日本"
)

// serverTextRenderers prints server text through each human renderer of
// this package. Each entry puts s in the server fields it prints.
var serverTextRenderers = map[string]func(s string) string{
	"describe": func(s string) string {
		var b bytes.Buffer
		fieldMap := map[string]string{"user": s}
		printTargetSummary(&b, &api.Target{
			Name: s, Aliases: []string{s}, Product: s, Host: s,
			Fqdn: &s, SecretRef: &s, SecretFieldMap: &fieldMap,
			PreferredImplId: &s, Notes: &s,
			Fingerprint: &map[string]interface{}{"product": s, "version": s, "probe_method": s},
			Extras:      map[string]interface{}{"note": s},
		})
		return b.String()
	},
	"describe notes only": func(s string) string {
		var b bytes.Buffer
		printTargetSummary(&b, &api.Target{Name: "t", Notes: &s})
		return b.String()
	},
	"describe probed version only": func(s string) string {
		var b bytes.Buffer
		printTargetSummary(&b, &api.Target{
			Name: "t", Fingerprint: &map[string]interface{}{"version": s},
		})
		return b.String()
	},
	"describe auth model only": func(s string) string {
		var b bytes.Buffer
		printTargetSummary(&b, &api.Target{Name: "t", AuthModel: api.AuthModel(s)})
		return b.String()
	},
	"describe high-risk source only": func(s string) string {
		var b bytes.Buffer
		highRisk := true
		source := api.TargetHighRiskSource(s)
		printTargetSummary(&b, &api.Target{Name: "t", HighRisk: &highRisk, HighRiskSource: &source})
		return b.String()
	},
	"probe": func(s string) string {
		var b bytes.Buffer
		extras := map[string]interface{}{"note": s}
		printFingerprint(&b, &api.FingerprintResult{
			Vendor: s, Product: s, Version: &s, Build: &s, Edition: &s,
			ProbeMethod: s, Extras: &extras,
		})
		return b.String()
	},
	"discover table": func(s string) string {
		var b bytes.Buffer
		printDiscoverTables(&b, &api.TargetsDiscoverResult{
			Discovered: []api.CandidateHint{{Name: s, Host: s, Confidence: api.CandidateHintConfidence(s)}},
			Skipped:    []api.SkippedConnector{{Name: s, Reason: s}},
		})
		return b.String()
	},
	"discover skipped line with --import-yaml": func(s string) string {
		var out, errOut bytes.Buffer
		_ = printImportYAML(&out, &errOut, "p", &api.TargetsDiscoverResult{
			Skipped: []api.SkippedConnector{{Name: s, Reason: s}},
		})
		return errOut.String()
	},
	"list": func(s string) string {
		var b bytes.Buffer
		printTargetsTable(&b, []api.TargetSummary{{Name: s, Aliases: []string{s}, Product: s, Host: s}})
		return b.String()
	},
	"list high-risk source only": func(s string) string {
		var b bytes.Buffer
		highRisk := true
		source := api.TargetSummaryHighRiskSource(s)
		printTargetsTable(&b, []api.TargetSummary{{Name: "t", HighRisk: &highRisk, HighRiskSource: &source}})
		return b.String()
	},
}

// TestRenderersShowServerControlCharactersAsEscapes — each renderer shows
// ESC, BEL, C1 and bidi characters in server text as visible escapes and
// sends none of them raw.
func TestRenderersShowServerControlCharactersAsEscapes(t *testing.T) {
	for name, render := range serverTextRenderers {
		t.Run(name, func(t *testing.T) {
			out := render(controlText)
			if !strings.Contains(out, `\x1b`) {
				t.Errorf("output has no visible \\x1b escape:\n%q", out)
			}
			if strings.ContainsAny(out, "\x1b\a\u009b\u202e") {
				t.Errorf("output holds a raw ESC, BEL, C1 or bidi character:\n%q", out)
			}
		})
	}
}

// TestRenderersPrintPlainServerTextUnchanged — text without control
// characters, also letters outside ASCII, is printed as it is.
func TestRenderersPrintPlainServerTextUnchanged(t *testing.T) {
	for name, render := range serverTextRenderers {
		t.Run(name, func(t *testing.T) {
			if out := render(plainText); !strings.Contains(out, plainText) {
				t.Errorf("output does not hold %q unchanged:\n%s", plainText, out)
			}
		})
	}
}
