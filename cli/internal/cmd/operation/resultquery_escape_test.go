// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package operation

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// rawUnsafe holds the characters a stored result must not send to the
// terminal raw: ESC, BEL, the one-byte C1 form of ESC [ (U+009B) and a
// right-to-left override (U+202E).
const rawUnsafe = "\x1b\a\u009b\u202e"

// renderResultQuery prints r the way `meho operation result-query` does
// without --json.
func renderResultQuery(r *ResultQueryResult) string {
	var b bytes.Buffer
	printResultQueryResult(&b, r)
	return b.String()
}

// TestResultQueryShowsServerControlCharactersAsEscapes — every result-query
// render shows ESC, BEL, C1 and bidi characters from the stored result as
// visible escapes. JSON keeps C1 and bidi characters as they are, and a
// text value read by --path decodes \u001b back to a raw ESC, so each
// render path needs the escape.
func TestResultQueryShowsServerControlCharactersAsEscapes(t *testing.T) {
	path := "/x"
	five := 5
	note := "cut\x1b[2K"
	// \u001b in JSON text decodes to ESC; C1 and bidi go in as raw UTF-8.
	jsonDoc := json.RawMessage("{\"name\":\"a\\u001b[2K\u009b\u202e\"}")
	cases := map[string]*ResultQueryResult{
		"rows": {
			HandleID: "h\x1b[2K", Rows: []json.RawMessage{jsonDoc}, ReturnedRows: 1,
			Coverage: "partial", CoverageNote: &note,
		},
		"rows that are not JSON": {
			HandleID: "h", Rows: []json.RawMessage{json.RawMessage("not json \x1b[2K\u202e")}, ReturnedRows: 1,
		},
		"path read of an object": {
			HandleID: "h\x1b[2K", Path: &path, ValueType: "object", Value: jsonDoc,
		},
		"path read of an array": {
			HandleID: "h\x1b[2K", Path: &path, ValueType: "array", Rows: []json.RawMessage{jsonDoc}, ReturnedRows: 1,
		},
		"path read of a text part": {
			HandleID: "h\x1b[2K", Path: &path, ValueType: "string",
			Value: json.RawMessage(`"a\u001b[31mb\u0007\u009b\u202e"`), ReturnedChars: &five, TotalChars: &five,
		},
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			out := renderResultQuery(r)
			if strings.ContainsAny(out, rawUnsafe) {
				t.Errorf("output holds a raw ESC, BEL, C1 or bidi character:\n%q", out)
			}
			if !strings.Contains(out, `\u202e`) {
				t.Errorf("output has no visible \\u202e escape:\n%q", out)
			}
		})
	}
}

// TestResultQueryTextPartKeepsItsLines — a text value read by --path, such
// as a configuration export, still prints one line per line, and letters
// outside ASCII print as they are.
func TestResultQueryTextPartKeepsItsLines(t *testing.T) {
	path := "/config"
	n := 20
	out := renderResultQuery(&ResultQueryResult{
		HandleID: "h", Path: &path, ValueType: "string",
		Value: json.RawMessage(`"Čačak 日本\nhost a\n"`), ReturnedChars: &n, TotalChars: &n,
	})
	if !strings.Contains(out, "Čačak 日本\nhost a\n") {
		t.Errorf("text part lost its lines or its letters:\n%q", out)
	}
}
