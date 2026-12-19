// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package connector

import (
	"bytes"
	"strings"
	"testing"

	"github.com/evoila/meho/cli/internal/api"
)

// controlText holds an "erase line" sequence, a BEL, the one-byte C1
// form of ESC [ (U+009B) and a right-to-left override (U+202E).
// plainText holds letters outside ASCII.
const (
	controlText = "a\x1b[2Kb\a\u009b\u202e"
	plainText   = "Čačak日本"
)

// serverTextRenderers prints server text through the review and groups
// renderers. Each entry puts s in the server fields it prints.
var serverTextRenderers = map[string]func(s string) string{
	"review": func(s string) string {
		var b bytes.Buffer
		operator := s
		needing := 1
		ops := []api.ConnectorReviewOp{{OpId: s, Summary: &s, SafetyLevel: s}}
		printReviewTable(&b, &api.ConnectorReviewPayload{
			ConnectorId: s, Product: s, Version: s, ImplId: s,
			Provenance: &[]api.ConnectorReviewProvenance{{Origin: s, Sha256: s, OperatorSub: &operator, Uri: s}},
			DeleteOpsBelowDestructive: &[]api.ConnectorReviewDeleteOp{{
				OpId: s, SafetyLevel: s, ExpectedSafetyLevel: s, Reason: s, NeedsCorrection: true,
			}},
			DeleteOpsNeedingCorrectionCount: &needing,
			Groups: []api.ConnectorReviewGroup{{
				GroupKey: s, Name: s, WhenToUse: s, ReviewStatus: s, Ops: ops,
			}},
			UngroupedOps: &ops,
		})
		return b.String()
	},
	"review kind only": func(s string) string {
		var b bytes.Buffer
		kind := api.ConnectorReviewPayloadKind(s)
		printReviewTable(&b, &api.ConnectorReviewPayload{ConnectorId: "c", Kind: &kind})
		return b.String()
	},
	"groups": func(s string) string {
		var b bytes.Buffer
		printGroupsTable(&b, &api.ImportedGroupsResponse{
			Items: []api.ImportedGroupRow{{
				ConnectorId: s, Scope: api.ImportedGroupRowScope(s), GroupKey: s,
				ReviewStatus: s, AttributesConfirmedBy: &s, Product: s,
			}},
			Connectors: []api.ImportedConnectorRow{{
				ConnectorId: s, Scope: api.ImportedConnectorRowScope(s), Product: s,
			}},
		})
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
