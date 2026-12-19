// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A keyring save that works removes the old file copy of the same login,
// so the old refresh token no longer sits in credentials.json and Load
// returns the fresh keyring token.
func TestFallbackStoreKeyringSaveEvictsStaleFileEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	file := NewFileStoreAt(path)
	stale := StoredToken{AccessToken: "old-access", RefreshToken: "made-up-old-refresh-7f3a"}
	if err := file.Save(DefaultService, "user", stale); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	keyring := &fakeStore{label: "OS keyring"}

	fresh := StoredToken{AccessToken: "new-access"}
	if err := newFallbackStore(keyring, file).Save(DefaultService, "user", fresh); err != nil {
		t.Fatalf("save: %v", err)
	}

	if _, err := file.Load(DefaultService, "user"); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("file entry should be gone, Load err = %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if strings.Contains(string(raw), "made-up-old-refresh-7f3a") {
		t.Error("the old refresh token is still on disk")
	}
	// Without the eviction the file entry (it has a refresh token) would
	// win over the fresh keyring entry.
	got, err := newFallbackStore(keyring, file).Load(DefaultService, "user")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.AccessToken != "new-access" {
		t.Errorf("Load returned %q, want the fresh keyring token", got.AccessToken)
	}
}

// The eviction removes only the saved login. Another backplane's login
// in the same credentials file stays.
func TestFallbackStoreKeyringSaveKeepsOtherFileEntries(t *testing.T) {
	file := NewFileStoreAt(filepath.Join(t.TempDir(), "credentials.json"))
	other := StoredToken{AccessToken: "other-access", RefreshToken: "other-refresh"}
	if err := file.Save(DefaultService, "other-backplane", other); err != nil {
		t.Fatalf("seed other: %v", err)
	}
	if err := file.Save(DefaultService, "user", StoredToken{AccessToken: "old"}); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	store := newFallbackStore(&fakeStore{label: "OS keyring"}, file)
	if err := store.Save(DefaultService, "user", StoredToken{AccessToken: "new"}); err != nil {
		t.Fatalf("save: %v", err)
	}

	got, err := file.Load(DefaultService, "other-backplane")
	if err != nil || got.RefreshToken != "other-refresh" {
		t.Errorf("other login changed: tok=%+v err=%v", got, err)
	}
}

// With no credentials file, a keyring save makes none.
func TestFallbackStoreKeyringSaveMakesNoFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "meho")
	path := filepath.Join(dir, "credentials.json")
	store := newFallbackStore(&fakeStore{label: "OS keyring"}, NewFileStoreAt(path))
	if err := store.Save(DefaultService, "user", StoredToken{AccessToken: "new"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("keyring save made %s (stat err = %v)", dir, err)
	}
}

// A file that can't be cleaned up fails the save, so the operator learns
// the old login is still on disk. The keyring still holds the new token
// and is the backend named to the operator. The error carries no token.
func TestFallbackStoreKeyringSaveReportsEvictionError(t *testing.T) {
	keyring := &fakeStore{label: "OS keyring"}
	file := &fakeStore{label: "credentials file", deleteErr: errors.New("disk is read-only")}
	store := newFallbackStore(keyring, file)
	tok := StoredToken{AccessToken: "made-up-new-access-7f3a", RefreshToken: "made-up-new-refresh-7f3a"}
	err := store.Save(DefaultService, "user", tok)
	if err == nil || !strings.Contains(err.Error(), "could not remove the old copy") {
		t.Fatalf("err = %v, want the eviction error", err)
	}
	if strings.Contains(err.Error(), "made-up-new") {
		t.Errorf("error carries a token: %v", err)
	}
	if file.deleteCalls != 1 {
		t.Errorf("eviction tries: got %d, want 1", file.deleteCalls)
	}
	if file.saveCalls != 0 {
		t.Errorf("file must not get the token; saveCalls = %d", file.saveCalls)
	}
	if !keyring.hasToken {
		t.Error("keyring lost the new token")
	}
	if got := store.Describe(); got != "OS keyring" {
		t.Errorf("describe = %q, want OS keyring", got)
	}
}

// A real credentials file that can't be read (broken JSON) holding an old
// login also fails the save, and neither the old nor the new refresh
// token shows in the error.
func TestFallbackStoreKeyringSaveReportsBrokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, []byte(`{"entries": {"made-up-old-refresh-7f3a"`), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	store := newFallbackStore(&fakeStore{label: "OS keyring"}, NewFileStoreAt(path))
	err := store.Save(DefaultService, "user", StoredToken{AccessToken: "new", RefreshToken: "made-up-new-refresh-7f3a"})
	if err == nil {
		t.Fatal("want an error for a credentials file that can't be read")
	}
	if strings.Contains(err.Error(), "made-up-old-refresh") || strings.Contains(err.Error(), "made-up-new-refresh") {
		t.Errorf("error carries a token: %v", err)
	}
}

// A keyring save that fails for another reason leaves the file alone:
// the file copy is then the only login left.
func TestFallbackStoreFailedKeyringSaveKeepsFileEntry(t *testing.T) {
	keyring := &fakeStore{label: "OS keyring", saveErr: errors.New("keychain locked")}
	file := &fakeStore{label: "credentials file"}
	if err := file.Save(DefaultService, "user", StoredToken{AccessToken: "old"}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := newFallbackStore(keyring, file).Save(DefaultService, "user", StoredToken{AccessToken: "new"}); err == nil {
		t.Fatal("expected the keyring error")
	}
	if file.deleteCalls != 0 || !file.hasToken {
		t.Errorf("file entry touched: deleteCalls=%d hasToken=%v", file.deleteCalls, file.hasToken)
	}
}
