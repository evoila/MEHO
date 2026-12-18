// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

// Package auth implements the operator authentication surface for the
// meho CLI: OAuth 2.0 device authorization (RFC 8628) against the
// backplane's Keycloak realm, plus cross-platform token persistence.
//
// Persistence is split behind a small TokenStore interface so the
// device-code flow and the cobra command never see the difference
// between an OS keyring backend (zalando/go-keyring) and the file
// fallback used on headless / CI hosts. ADR 0004 locks the keyring
// choice and the file-fallback location.
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/evoila/meho/cli/internal/privatefile"
)

// StoredToken is the persisted shape of a successful login. The CLI
// re-reads this in subsequent commands (meho status, future ops) so
// every field the operator depends on for follow-up work is captured
// here — not just the access token.
//
// JSON tags are stable: the file-fallback backend serialises this
// shape verbatim, so a rename here is a wire-compat break for hosts
// that persist tokens between CLI upgrades. Treat the field names as
// part of the public contract.
type StoredToken struct {
	// BackplaneURL is the canonical address of the backplane this
	// token authenticates against. Stored alongside the token so
	// future commands don't have to be re-told which backplane the
	// operator targets.
	BackplaneURL string `json:"backplane_url"`
	// Issuer is the Keycloak realm URL the token was issued by.
	// Persisted so subsequent commands can refresh / introspect
	// without re-running discovery.
	Issuer string `json:"issuer"`
	// ClientID is the OAuth client identifier the device flow used.
	// Persisted so a future `meho refresh` (v0.2) can rebuild the
	// oauth2.Config without another discovery roundtrip.
	ClientID string `json:"client_id"`
	// AccessToken is the bearer token operators pass to the backplane.
	AccessToken string `json:"access_token"`
	// RefreshToken is captured for v0.2's refresh path; v0.1 never
	// uses it, but storing it now means v0.2 can light up without a
	// token-store schema migration. Empty when the IdP didn't issue
	// one (rare for confidential clients, common for public clients
	// configured without offline_access).
	RefreshToken string `json:"refresh_token,omitempty"`
	// IDToken is the OIDC id_token; persisted for future identity
	// claims the backplane might require beyond the access token's
	// surface.
	IDToken string `json:"id_token,omitempty"`
	// TokenType is almost always "Bearer". Captured verbatim so the
	// CLI replays whatever the IdP set on every backplane request.
	TokenType string `json:"token_type,omitempty"`
	// Expiry is the access token's expiration moment in UTC. Zero
	// when the IdP omitted expires_in (treat as "unknown — try and
	// see"). Compared via time.Now().After() at request time.
	Expiry time.Time `json:"expiry,omitempty"`
	// SavedAt is the moment this entry was last persisted, in UTC.
	// Stamped by every backend's Save (via stampSavedAt) on every
	// write — keyring, file, and the fallback wrapper alike — so Load
	// can reconcile a keyring/file split-brain by recency when both
	// backends hold a usable token (#3320). Backwards-compatible: an
	// entry written by a CLI that predates this field deserialises to
	// the zero value, which sorts as "oldest" — so a freshly-written,
	// timestamped entry always wins over a legacy un-timestamped one.
	SavedAt time.Time `json:"saved_at,omitempty"`
	// SessionID is a random id made at `meho login`. The CLI sends it in
	// the Meho-Session-Id header on every request, so the backplane can
	// record it as the session of each audit row. A token refresh keeps
	// it; the next login makes a new one.
	SessionID string `json:"session_id,omitempty"`
}

// TokenStore is the storage backend for credentials persisted across
// meho invocations. The interface is the seam between the OS keyring
// (preferred — leans on Keychain / Secret Service / Wincred) and the
// file fallback used on headless hosts where no keyring service is
// available.
//
// Service / user terminology matches zalando/go-keyring's API surface
// so the keyring backend can pass values through verbatim. The file
// backend interprets (service, user) as a logical addressing pair
// even though only one credential is stored per host in v0.1.
type TokenStore interface {
	// Save persists tok under the (service, user) key. Overwrites any
	// existing entry. Returns the underlying backend error unwrapped
	// so callers can distinguish per-platform failures (e.g.
	// keyring.ErrUnsupportedPlatform) when they need to fall back.
	Save(service, user string, tok StoredToken) error
	// Load reads the token persisted under (service, user). Returns
	// ErrTokenNotFound when no entry exists; this sentinel lets the
	// caller distinguish "operator never logged in" from "storage is
	// broken".
	Load(service, user string) (StoredToken, error)
	// Delete removes the entry under (service, user). Returns nil if
	// the entry was absent — delete is idempotent, matching the
	// posture of every other secret-store delete in the
	// cobra-CLI ecosystem (gh, argocd, flux).
	Delete(service, user string) error
	// Describe returns a short human-readable label for the backend
	// (e.g. "OS keyring", "credentials file at ~/.config/meho/...").
	// Used by the login command's success message so the operator
	// knows which storage backend received their token. Carries no
	// secret content — safe to log.
	Describe() string
}

// ErrTokenNotFound is returned by Load when no token exists under the
// given (service, user). Callers (meho status, future auth checks)
// use errors.Is to distinguish "first-time user" from a real backend
// failure.
var ErrTokenNotFound = errors.New("meho: no stored token")

// DefaultService is the canonical service name the CLI registers
// under in the OS keyring. One entry per (service, user) pair — v0.1
// uses ("meho", <backplane-url>) so a single host can hold tokens
// for several backplanes once a hypothetical v0.2 multi-tenant CLI
// lands without a key-shape migration.
const DefaultService = "meho"

// keyringStore is the OS-keychain-backed TokenStore. Set on macOS via
// Keychain, on Linux via Secret Service (D-Bus), on Windows via
// Wincred. The library returns keyring.ErrUnsupportedPlatform when
// none of those are available (most CI containers, sshed hosts
// without a D-Bus session) — the constructor below tests for that
// condition up front and falls back to fileStore.
type keyringStore struct{}

// stampSavedAt records the current time as the entry's persistence
// moment. Called by every concrete backend's Save so a token carries a
// fresh saved_at no matter which store wrote it — the reconciliation in
// fallbackStore.Load compares this to break a keyring/file tie by
// recency (#3320). Keeping it in one helper means every Save path agrees
// on the stamp; single-backend semantics are unchanged (a bare
// keyringStore / fileStore simply timestamps its own writes, and a
// login performed under MEHO_KEYRING_DISABLE=1 no longer persists a zero
// saved_at that a later stamped keyring entry could out-rank).
func stampSavedAt(tok StoredToken) StoredToken {
	tok.SavedAt = time.Now().UTC()
	return tok
}

// Save serialises tok as JSON and stores it as a single keyring
// secret. The serialisation keeps every field round-trippable, which
// matters because the file fallback writes the identical JSON shape
// and we want the two backends to be transparent to callers.
func (keyringStore) Save(service, user string, tok StoredToken) error {
	tok = stampSavedAt(tok)
	blob, err := json.Marshal(tok)
	if err != nil {
		return fmt.Errorf("meho: marshal token: %w", err)
	}
	if err := keyring.Set(service, user, string(blob)); err != nil {
		return fmt.Errorf("meho: keyring set: %w", err)
	}
	return nil
}

// Load fetches the JSON-serialised token from the keyring and
// deserialises it. keyring.ErrNotFound is translated to the package
// ErrTokenNotFound sentinel so callers don't have to import the
// backend's error symbols.
func (keyringStore) Load(service, user string) (StoredToken, error) {
	raw, err := keyring.Get(service, user)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return StoredToken{}, ErrTokenNotFound
		}
		return StoredToken{}, fmt.Errorf("meho: keyring get: %w", err)
	}
	var tok StoredToken
	if err := json.Unmarshal([]byte(raw), &tok); err != nil {
		return StoredToken{}, fmt.Errorf("meho: unmarshal token: %w", err)
	}
	return tok, nil
}

// Delete removes the keyring entry; absence is not an error.
func (keyringStore) Delete(service, user string) error {
	if err := keyring.Delete(service, user); err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("meho: keyring delete: %w", err)
	}
	return nil
}

// Describe identifies this backend in operator-facing messages.
func (keyringStore) Describe() string { return "OS keyring" }

// fileStore is the headless-host fallback. Persistence is a single
// JSON file at <credsDir>/credentials.json with mode 0600 — strict
// enough that an operator who accidentally `cat`s it knows it's a
// secret, lax enough that the same UID can read it back without sudo.
// One file holds the entire map of (service, user) → StoredToken so
// hosts that target several backplanes still survive a single chmod.
type fileStore struct {
	// path is the absolute file location. Set by newFileStore via
	// resolveCredsPath so the resolution discipline (XDG_CONFIG_HOME
	// then $HOME/.config, with a 0700 parent dir) lives in one
	// place and is straightforward to unit-test by passing a tmpdir.
	path string
}

// fileBlob is the on-disk schema. Wrapped in a struct rather than
// stored as a bare map so future fields (schema version, last-used
// timestamp) can be added without breaking older readers that ignore
// unknown JSON keys by default.
type fileBlob struct {
	// Entries is keyed by "<service>\x00<user>" — the NUL separator
	// is illegal in both service names and URLs so it can never
	// collide with a legitimate component. Concatenation keeps the
	// JSON shape flat for human inspection.
	Entries map[string]StoredToken `json:"entries"`
}

// fileKey concatenates service and user with a NUL separator so the
// composed string is unambiguously decomposable. Used only as the
// in-memory map key; the on-disk JSON still serialises the
// concatenated form because rendering "user\x00service" in JSON
// (via base64 or escaping) buys nothing operators ever read by hand.
func fileKey(service, user string) string {
	return service + "\x00" + user
}

// lockWait is how long a change of the credentials file or the config
// file waits for another meho command that changes the same file.
var lockWait = 5 * time.Second

func (s *fileStore) Save(service, user string, tok StoredToken) error {
	tok = stampSavedAt(tok)
	return s.update(func(blob *fileBlob) bool {
		blob.Entries[fileKey(service, user)] = tok
		return true
	})
}

func (s *fileStore) Load(service, user string) (StoredToken, error) {
	blob, err := s.read()
	if err != nil {
		return StoredToken{}, err
	}
	tok, ok := blob.Entries[fileKey(service, user)]
	if !ok {
		return StoredToken{}, ErrTokenNotFound
	}
	return tok, nil
}

func (s *fileStore) Delete(service, user string) error {
	// A Delete with nothing to remove makes no folder and no lock file.
	blob, err := s.read()
	if err != nil {
		return err
	}
	if _, ok := blob.Entries[fileKey(service, user)]; !ok {
		return nil
	}
	return s.update(func(blob *fileBlob) bool {
		if _, ok := blob.Entries[fileKey(service, user)]; !ok {
			return false
		}
		delete(blob.Entries, fileKey(service, user))
		return true
	})
}

// update reads the credentials file, lets change edit the entries, and
// writes the file again when change returns true. It holds the lock of
// the file from the read to the write, so two meho commands that save a
// login at the same time both keep their entry.
func (s *fileStore) update(change func(*fileBlob) bool) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("meho: create credentials dir: %w", err)
	}
	unlock, err := privatefile.Lock(s.path, lockWait)
	if err != nil {
		return fmt.Errorf("meho: lock credentials: %w", err)
	}
	defer unlock()
	blob, err := s.read()
	if err != nil {
		return err
	}
	if blob.Entries == nil {
		blob.Entries = make(map[string]StoredToken)
	}
	if !change(&blob) {
		return nil
	}
	return s.write(blob)
}

// Describe identifies the file backend and its on-disk location.
// The path is part of the message so an operator with no shell
// history knows exactly which file to inspect / chmod / delete.
func (s *fileStore) Describe() string {
	return fmt.Sprintf("credentials file at %s", s.path)
}

// read returns an empty fileBlob when the credentials file is absent;
// any other read error (permissions, malformed JSON) propagates.
func (s *fileStore) read() (fileBlob, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileBlob{Entries: map[string]StoredToken{}}, nil
		}
		return fileBlob{}, fmt.Errorf("meho: read credentials: %w", err)
	}
	var blob fileBlob
	if err := json.Unmarshal(data, &blob); err != nil {
		return fileBlob{}, fmt.Errorf("meho: parse credentials: %w", err)
	}
	return blob, nil
}

// write serialises the blob to an owner-only file (privatefile: mode
// 0600, and on Windows an access list for the current user only) in a
// 0700 dir that update made. The caller holds the lock of the file.
// Uses an atomic write (tmpfile + rename) so a partial
// flush can't truncate the existing file — token storage that
// silently empties on a bad flush is the worst-of-both outcome.
func (s *fileStore) write(blob fileBlob) error {
	data, err := json.MarshalIndent(blob, "", "  ")
	if err != nil {
		return fmt.Errorf("meho: marshal credentials: %w", err)
	}
	if err := privatefile.Write(s.path, data); err != nil {
		return fmt.Errorf("meho: write credentials: %w", err)
	}
	return nil
}

// resolveCredsPath returns the XDG-correct credentials path:
// $XDG_CONFIG_HOME/meho/credentials.json when XDG_CONFIG_HOME is set,
// otherwise $HOME/.config/meho/credentials.json. Mirrors the
// convention every modern Linux CLI follows (gh, argocd, flux).
// Exported indirectly via NewFileStore so tests can pass in a tmpdir
// without having to set environment variables.
func resolveCredsPath() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "meho", "credentials.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("meho: locate home dir: %w", err)
	}
	return filepath.Join(home, ".config", "meho", "credentials.json"), nil
}

// NewFileStore constructs a fileStore at the XDG-resolved location.
// Exposed for the rare case where a caller wants to force the file
// backend explicitly (testing, headless CI runs that pre-set the
// MEHO_KEYRING_DISABLE escape hatch).
func NewFileStore() (TokenStore, error) {
	path, err := resolveCredsPath()
	if err != nil {
		return nil, err
	}
	return &fileStore{path: path}, nil
}

// NewFileStoreAt is the test-friendly constructor: takes the file
// path verbatim, skips XDG resolution. Used by unit tests and by the
// disable-keyring escape hatch test.
func NewFileStoreAt(path string) TokenStore {
	return &fileStore{path: path}
}

// NewTokenStore picks the right backend:
//
//  1. If MEHO_KEYRING_DISABLE is set to a non-empty value, use the
//     file backend unconditionally. This is the documented escape
//     hatch for CI hosts and operators who explicitly want the file
//     backend even when a keyring is present (e.g. shared dev hosts
//     where the keyring is somebody else's session).
//  2. Probe the OS keyring with a no-op delete on a sentinel key.
//     Any error indicating "no keyring available" (the package
//     ErrUnsupportedPlatform on platforms without a backend, or a
//     keyring.Get failure on Linux hosts where Secret Service is
//     unreachable) routes us to the file backend.
//  3. Otherwise, return the keyring backend **wrapped in a
//     fallbackStore** that transparently retries against the file
//     backend on runtime size errors. macOS's legacy Keychain
//     `kSecValueData` path caps a single value at ~4 KiB and
//     go-keyring's add-generic-password shell-out enforces a
//     4096-byte command-line limit; an OIDC token bundle
//     (access_token + refresh_token + id_token JSON-wrapped, plus
//     go-keyring's `go-keyring-base64:` chunk marker) regularly
//     exceeds that and surfaces as keyring.ErrSetDataTooBig. The
//     wrapper catches that specific sentinel and writes to the file
//     backend instead, leaving every other keyring failure (D-Bus
//     down, locked Keychain, etc.) to propagate unchanged.
//
// Probe-then-fallback is necessary because the zalando/go-keyring
// library doesn't expose an "is the keyring available?" function —
// the documented pattern (per its README and per upstream issue #95
// of github.com/99designs/keyring which has the same shape) is to
// call Set/Get on a sentinel and inspect the error.
func NewTokenStore() (TokenStore, error) {
	if disabled := os.Getenv("MEHO_KEYRING_DISABLE"); disabled != "" {
		return NewFileStore()
	}
	if keyringAvailable() {
		file, err := NewFileStore()
		if err != nil {
			return nil, err
		}
		return newFallbackStore(keyringStore{}, file), nil
	}
	return NewFileStore()
}

// fallbackStore wraps a primary TokenStore with a secondary that
// catches a narrowly-defined runtime failure. The intended pairing is
// keyringStore (primary) + fileStore (secondary): if `keyring.Set`
// rejects an oversized token bundle with keyring.ErrSetDataTooBig the
// wrapper transparently re-saves to the file store and remembers that
// fact so `Describe()` (which the login command surfaces in its
// success message) names the backend that actually received the
// token.
//
// Other failure modes from the primary — D-Bus unreachable, Keychain
// locked, etc. — are left to surface unchanged. We deliberately match
// on the typed sentinel rather than a substring of the error message
// so a future go-keyring release that rewords the error string can't
// silently change which failures route to the file fallback.
//
// The two backends are kept from diverging into a split-brain (#3320):
//
//   - On a keyring Save that succeeds, Save evicts any entry the file
//     still holds for the same (service, user) from an earlier
//     size-triggered fallback, so no stale token is left on disk. If
//     that eviction fails, Save returns an error.
//   - On a size-triggered fallback, Save also *evicts* any entry the
//     keyring still holds for the same (service, user) — a smaller,
//     now-stale login that fit under the cap — so a later Load can't
//     hand back that shadow instead of the fresh file token.
//   - Load reads *both* backends and returns the more usable one:
//     the entry that still carries a refresh_token wins (it's the one
//     that can silently renew the session), and when that doesn't
//     decide it, the more recently written entry (by SavedAt) wins.
//     It no longer unconditionally trusts the keyring. A non-not-found
//     primary error (locked Keychain, D-Bus unreachable, malformed
//     entry) still surfaces unchanged so a real keyring outage isn't
//     masked by a possibly-stale file entry.
//   - Delete clears *both* backends so no entry can be stranded to
//     shadow a later login.
type fallbackStore struct {
	primary   TokenStore
	secondary TokenStore

	// mu guards lastBackend. Save can be racy if a future caller
	// drives Save concurrently from multiple goroutines (today
	// `meho login` is single-threaded, but the v0.2 refresh path
	// may run a background renew while the foreground is also
	// touching the store).
	mu          sync.Mutex
	lastBackend TokenStore
}

// newFallbackStore is the package-internal constructor so tests can
// build a fallback over any pair of TokenStore implementations.
func newFallbackStore(primary, secondary TokenStore) *fallbackStore {
	return &fallbackStore{
		primary:     primary,
		secondary:   secondary,
		lastBackend: primary,
	}
}

// Save tries the primary store first. On a size-rejection sentinel —
// keyring.ErrSetDataTooBig, raised by go-keyring's macOS and Windows
// backends when the password payload exceeds the platform's hard cap —
// we transparently retry against the secondary and record that the
// secondary now holds the token. Every other primary-side error
// propagates unchanged so unrelated keyring failures (locked Keychain,
// D-Bus down) still surface to the operator.
func (s *fallbackStore) Save(service, user string, tok StoredToken) error {
	// The saved_at stamp is applied by whichever concrete backend
	// (keyringStore / fileStore) ends up writing — see stampSavedAt —
	// so every Save path, wrapped or bare, records a fresh timestamp
	// (#3320). Each Save is a fresh persistence event, including the
	// post-refresh re-save whose token was derived from an entry that
	// already carried an older SavedAt.
	err := s.primary.Save(service, user, tok)
	if err == nil {
		// The keyring now holds the fresh token. An earlier login that
		// was too big for the keyring may have left a copy in the file
		// (credentials.json). Evict it so no stale refresh token stays
		// on disk and a later Load can't pick it over the keyring entry.
		// fileStore.Delete maps "absent" to nil and makes no file, so an
		// error here is a real failure (rights, lock, broken JSON). It
		// fails the Save: the old refresh token would stay on disk.
		derr := s.secondary.Delete(service, user)
		s.mu.Lock()
		s.lastBackend = s.primary
		s.mu.Unlock()
		if derr != nil {
			return fmt.Errorf("meho: saved the token in %s, but could not remove the old copy from %s: %w",
				s.primary.Describe(), s.secondary.Describe(), derr)
		}
		return nil
	}
	if !errors.Is(err, keyring.ErrSetDataTooBig) {
		return err
	}
	if ferr := s.secondary.Save(service, user, tok); ferr != nil {
		// Both backends failed. Surface the file-store error wrapped
		// so the operator sees the real disk-side problem; mention
		// the keyring rejection too so they understand why we tried
		// the file store at all.
		return fmt.Errorf("meho: keyring rejected token by size (%v) and file fallback also failed: %w", err, ferr)
	}
	// The keyring can't hold this bundle (too big), but it may still
	// hold a smaller, now-stale entry for the same (service, user) from
	// an earlier login that fit under the cap. Evict it so a later Load
	// can't return that shadow instead of the fresh file token (#3320).
	// Best-effort: keyringStore.Delete already maps ErrNotFound to nil,
	// and a delete failure must not fail a Save that already succeeded
	// on the file backend.
	_ = s.primary.Delete(service, user)
	s.mu.Lock()
	s.lastBackend = s.secondary
	s.mu.Unlock()
	return nil
}

// Load reconciles the two backends instead of blindly trusting the
// keyring (#3320). It reads both and returns the more usable entry:
//
//   - A non-not-found error from the primary (locked Keychain, D-Bus
//     unreachable, malformed entry) surfaces immediately — a real
//     keyring outage must not be masked by a possibly-stale file entry,
//     and the secondary is not even consulted.
//   - When both backends hold an entry, preferUsable picks the one that
//     still carries a refresh_token (the session it can silently renew),
//     falling back to the more recently written (SavedAt) entry.
//   - When only one backend holds an entry, that entry is returned. This
//     also closes the cross-invocation gap: a previous run that hit the
//     size-fallback path on Save left the token in the secondary, and a
//     fresh fallbackStore in the next process finds it there.
//   - When neither backend holds an entry, ErrTokenNotFound propagates.
//
// A malformed / unreadable secondary is tolerated when the primary
// held a usable token; otherwise its error surfaces.
func (s *fallbackStore) Load(service, user string) (StoredToken, error) {
	primaryTok, primaryErr := s.primary.Load(service, user)
	if primaryErr != nil && !errors.Is(primaryErr, ErrTokenNotFound) {
		return StoredToken{}, primaryErr
	}

	secondaryTok, secondaryErr := s.secondary.Load(service, user)
	if secondaryErr != nil && !errors.Is(secondaryErr, ErrTokenNotFound) {
		// The file backend is genuinely broken. Prefer the primary's
		// token if it had one rather than failing the command; only
		// surface the secondary error when the primary had nothing.
		if primaryErr == nil {
			return primaryTok, nil
		}
		return StoredToken{}, secondaryErr
	}

	primaryHas := primaryErr == nil
	secondaryHas := secondaryErr == nil
	switch {
	case primaryHas && secondaryHas:
		return preferUsable(primaryTok, secondaryTok), nil
	case primaryHas:
		return primaryTok, nil
	case secondaryHas:
		return secondaryTok, nil
	default:
		return StoredToken{}, ErrTokenNotFound
	}
}

// preferUsable chooses between a keyring (primary) and file (secondary)
// entry that both exist for the same (service, user). The entry that
// still carries a refresh_token wins, because that is the one the CLI
// can silently renew from after the short access-token lifetime; an
// empty refresh_token is the stale-shadow signature this bug is about
// (#3320). When both or neither carry a refresh_token, the more
// recently written entry (by SavedAt) wins; ties — including two zero
// timestamps from pre-#3320 CLIs — resolve to the primary, preserving
// the keyring's status as the canonical backend.
func preferUsable(primary, secondary StoredToken) StoredToken {
	if SecondaryWins(primary, secondary) {
		return secondary
	}
	return primary
}

// SecondaryWins is the rule preferUsable applies, exposed so a
// diagnostic such as `meho doctor` can say which store the CLI will
// read without copying the rule: the entry with a refresh_token wins;
// when both or neither have one, the more recently saved entry wins;
// a tie goes to the primary (the keyring).
func SecondaryWins(primary, secondary StoredToken) bool {
	primaryRenewable := primary.RefreshToken != ""
	secondaryRenewable := secondary.RefreshToken != ""
	if primaryRenewable != secondaryRenewable {
		return secondaryRenewable
	}
	return secondary.SavedAt.After(primary.SavedAt)
}

// Delete clears the entry from BOTH backends so no copy can be
// stranded to shadow a later login (#3320). Delete is idempotent in
// each backend (absence maps to nil), so the combined result is nil
// unless both backends returned a real error — in which case the
// primary's is surfaced. A failure in one backend still lets the other
// removal stand.
func (s *fallbackStore) Delete(service, user string) error {
	primaryErr := s.primary.Delete(service, user)
	secondaryErr := s.secondary.Delete(service, user)
	if primaryErr != nil && secondaryErr != nil {
		return primaryErr
	}
	return nil
}

// Describe names the backend that received the most recent Save. The
// login command prints this in its success message so the operator
// knows where the token landed — critical when the fallback fired,
// because the on-disk file path is the recovery breadcrumb if anything
// in the rest of the system misbehaves.
func (s *fallbackStore) Describe() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastBackend.Describe()
}

// keyringAvailable probes whether the OS keyring is usable. We use
// Get against a sentinel key rather than Set so we never leave
// state behind; ErrNotFound is the success signal (keyring is
// reachable, the sentinel just isn't there). Any other error means
// the keyring is unreachable on this host.
func keyringAvailable() bool {
	_, err := keyring.Get(DefaultService+"-probe", "meho-availability-check")
	if err == nil {
		// Sentinel exists from a prior run — keyring is reachable.
		return true
	}
	return errors.Is(err, keyring.ErrNotFound)
}
