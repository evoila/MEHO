// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package keycloak

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/evoila/meho/cli/internal/auth"
)

// checkKeycloakBaseURL refuses a Keycloak URL that would send the
// master-realm admin password and the admin token in the clear. Only
// https:// is taken. A plain http:// URL is taken only when the operator
// asked for it with --insecure-allow-http and the host is this machine
// (localhost, 127.0.0.0/8 or ::1), e.g. a `kubectl port-forward` — the
// same rule `meho login` applies to the backplane URL.
func checkKeycloakBaseURL(raw string, allowHTTPLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		// The text the operator gave is not echoed: it can carry a
		// password or token in its user part or query.
		return errors.New(
			"--keycloak-base-url is not a full URL like https://keycloak.example.com")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if !auth.IsLoopbackHost(u.Hostname()) {
			return fmt.Errorf(
				"--keycloak-base-url must use https:// — a plain http:// URL "+
					"would send the admin password and token in the clear to %s",
				u.Hostname())
		}
		if !allowHTTPLoopback {
			return fmt.Errorf(
				"--keycloak-base-url uses plain http:// to %s; add "+
					"--insecure-allow-http to allow it for this machine only",
				u.Hostname())
		}
		return nil
	default:
		return fmt.Errorf(
			"--keycloak-base-url must use https://, not %q", u.Scheme)
	}
}

// errRedirect is the fixed error for any 3xx answer from Keycloak. It
// names neither the redirect target nor the answer body, since either
// can carry a password or token.
var errRedirect = errors.New(
	"keycloak answered with a redirect; not following it, so the admin " +
		"password and token stay with the URL you gave. Put the final " +
		"Keycloak URL in --keycloak-base-url")

// withoutRedirects returns a copy of c that never follows a redirect.
// A 307/308 redirect would resend the form with the admin password to
// wherever Keycloak (or something in between) points, so any 3xx answer
// stops the run with errRedirect instead.
//
// CheckRedirect alone is not enough: an error from it comes back wrapped
// with the raw Location URL. So CheckRedirect hands the 3xx answer back
// unread, and the transport turns it into errRedirect.
func withoutRedirects(c *http.Client) *http.Client {
	var cp http.Client
	if c != nil {
		cp = *c
	}
	next := cp.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	cp.Transport = noRedirectTransport{next: next}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

type noRedirectTransport struct{ next http.RoundTripper }

func (t noRedirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, errRedirect
	}
	return resp, nil
}
