// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package output

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestAuditIDFromResponse(t *testing.T) {
	if got := AuditIDFromResponse(nil); got != nil {
		t.Errorf("nil response: got %v", *got)
	}
	r := &http.Response{Header: http.Header{}}
	if got := AuditIDFromResponse(r); got != nil {
		t.Errorf("no header: got %v", *got)
	}
	r.Header.Set("meho-audit-id", "abc")
	if got := AuditIDFromResponse(r); got == nil || *got != "abc" {
		t.Errorf("header set: got %v", got)
	}
}

func TestWriteAuditReceipt(t *testing.T) {
	var buf bytes.Buffer
	WriteAuditReceipt(&buf, nil)
	empty := ""
	WriteAuditReceipt(&buf, &empty)
	if buf.Len() != 0 {
		t.Errorf("nil or empty id should print nothing; got %q", buf.String())
	}
	id := "abc"
	WriteAuditReceipt(&buf, &id)
	if buf.String() != "audit receipt: abc\n" {
		t.Errorf("got %q", buf.String())
	}
}

// TestWriteAuditReceiptShowsControlCharactersAsEscapes — an audit id from
// the server with ESC, BEL, C1 or bidi characters prints them as visible
// escapes, never raw.
func TestWriteAuditReceiptShowsControlCharactersAsEscapes(t *testing.T) {
	var buf bytes.Buffer
	id := "a\x1b[2Kb\a\u009b\u202e"
	WriteAuditReceipt(&buf, &id)
	if !strings.Contains(buf.String(), `\x1b`) {
		t.Errorf("no visible \\x1b escape: %q", buf.String())
	}
	if strings.ContainsAny(buf.String(), "\x1b\a\u009b\u202e") {
		t.Errorf("raw ESC, BEL, C1 or bidi character in %q", buf.String())
	}
}
