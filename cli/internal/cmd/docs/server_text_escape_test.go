// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package docs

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

// serverTextRenderers prints server text through the search and read
// renderers. Each entry puts s in the server fields it prints.
var serverTextRenderers = map[string]func(s string) string{
	"search": func(s string) string {
		var b bytes.Buffer
		printSearchTable(&b, &api.SearchDocsResponse{Chunks: []api.DocsChunk{{DocumentId: &s, Content: s}}})
		return b.String()
	},
	"search across collections": func(s string) string {
		var b bytes.Buffer
		printSearchTable(&b, &api.SearchDocsResponse{Chunks: []api.DocsChunk{{Collection: &s, DocumentId: &s, Content: s}}})
		return b.String()
	},
	"read": func(s string) string {
		var b bytes.Buffer
		text := "first line\n" + s + "\nlast line"
		printReadResult(&b, &api.DocsReadResult{Title: &s, SourceUrl: &s, Text: &text, Next: &s})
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

// TestReadKeepsTheLinesOfTheText — the text of a read still prints one
// line per line; only the characters inside a line are escaped.
func TestReadKeepsTheLinesOfTheText(t *testing.T) {
	var b bytes.Buffer
	text := "first line\nsecond \x1b[31mline\n"
	printReadResult(&b, &api.DocsReadResult{Text: &text})
	if !strings.Contains(b.String(), "first line\nsecond \\x1b[31mline\n") {
		t.Errorf("read text lost its lines or its escape:\n%q", b.String())
	}
}
