// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestOperationDescriptorKeepsNullFactsConfirmation checks that an operation
// with no group confirmation (any operation that is not imported) keeps
// "facts_confirmation": null through a decode and an encode, and that a value
// is kept as that value.
func TestOperationDescriptorKeepsNullFactsConfirmation(t *testing.T) {
	var none OperationDescriptor
	if err := json.Unmarshal([]byte(`{"op_id":"x","facts_confirmation":null}`), &none); err != nil {
		t.Fatalf("decode null: %v", err)
	}
	if none.FactsConfirmation != nil {
		t.Fatalf("facts_confirmation = %+v, want nil", none.FactsConfirmation)
	}
	out, err := json.Marshal(none)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !strings.Contains(string(out), `"facts_confirmation":null`) {
		t.Fatalf("encoded %s, want facts_confirmation null", out)
	}

	var some OperationDescriptor
	body := `{"op_id":"x","facts_confirmation":{"confirmed":false,"confirmed_by":null,"confirmed_at":null}}`
	if err := json.Unmarshal([]byte(body), &some); err != nil {
		t.Fatalf("decode value: %v", err)
	}
	got := some.FactsConfirmation
	if got == nil || got.Confirmed || got.ConfirmedBy != nil || got.ConfirmedAt != nil {
		t.Fatalf("facts_confirmation = %+v, want confirmed false with no name and no time", got)
	}
	out, err = json.Marshal(some)
	if err != nil {
		t.Fatalf("encode value: %v", err)
	}
	if !strings.Contains(string(out), `"facts_confirmation":{"confirmed":false`) {
		t.Fatalf("encoded %s, want the confirmation object", out)
	}
}
