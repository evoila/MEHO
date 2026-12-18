// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package keycloak

import (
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
	if err != nil || u.Host == "" {
		return fmt.Errorf(
			"--keycloak-base-url %q is not a full URL like https://keycloak.example.com",
			raw)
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

// withoutRedirects returns a copy of c that never follows a redirect.
// A 307/308 redirect would resend the form with the admin password to
// wherever Keycloak (or something in between) points, so a redirect
// stops the run instead. The operator then puts the final Keycloak URL
// in --keycloak-base-url.
func withoutRedirects(c *http.Client) *http.Client {
	cp := *c
	cp.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		return fmt.Errorf(
			"keycloak answered with a redirect to %s; not following it, "+
				"so the admin password and token stay with the URL you gave. "+
				"Put the final Keycloak URL in --keycloak-base-url",
			req.URL.Host)
	}
	return &cp
}
