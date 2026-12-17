// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package cmd

import (
	"context"
	"fmt"
	"net/http"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/cmd/admin/keycloak"
)

// approvalSignInCheckName names the doctor line for the approval
// sign-in: the login flow `meho approval sign-in level` that `meho approvals
// approve` signs in through, and its binding to the approval client.
const approvalSignInCheckName = "approval sign-in"

// approvalFlowDocs is the page that sets the flow up on a running realm.
const approvalFlowDocs = "https://evoila.github.io/meho/install/keycloak-realm/#add-the-approval-flow-to-a-running-realm-through-meho"

// approvalFlowFix is the fix for a missing flow or binding.
const approvalFlowFix = "a platform admin runs the operation keycloak.authflow.ensure_approval_flow " +
	"on the Keycloak target and approves it (the platform admin who asked may approve it); " +
	"with the built-in Keycloak, `helm upgrade` does it too; see " + approvalFlowDocs

// addApprovalSignInCheck adds one line with the state of the approval
// sign-in that the backplane reports in /api/v1/health (approvals.sign_in).
// Only "ok" passes. Every other state is a warning: the doctor checks
// this machine, and the fix is on the server.
func addApprovalSignInCheck(r *doctorReport, h *api.HealthResponse) {
	if h.Approvals == nil || h.Approvals.SignIn == nil {
		r.add(authed(approvalSignInCheckName, doctorWarn, "",
			"the backplane does not report the approval sign-in (older version); cannot check", ""))
		return
	}
	s := h.Approvals.SignIn
	flow := "meho approval sign-in level"
	if s.Flow != nil && *s.Flow != "" {
		flow = *s.Flow
	}
	detail := ""
	if s.Detail != nil {
		detail = *s.Detail
	}
	switch s.State {
	case api.ApprovalSignInStatusStateOk:
		r.add(authed(approvalSignInCheckName, doctorOK, "",
			fmt.Sprintf("the client %s signs in through the login flow %q", s.Client, flow), ""))
	case api.ApprovalSignInStatusStateFlowMissing:
		r.add(authed(approvalSignInCheckName, doctorWarn, "",
			fmt.Sprintf("the realm has no login flow %q; `meho approvals approve` then uses the realm's normal sign-in", flow),
			approvalFlowFix))
	case api.ApprovalSignInStatusStateNotBound:
		r.add(authed(approvalSignInCheckName, doctorWarn, "",
			fmt.Sprintf("the login flow %q is not bound: %s", flow, detail), approvalFlowFix))
	case api.ApprovalSignInStatusStateFlowDiffers:
		r.add(authed(approvalSignInCheckName, doctorWarn, "",
			fmt.Sprintf("the login flow %q or the approval level differs from MEHO's: %s", flow, detail),
			"a Keycloak admin fixes what the line names: the flow's steps (the level step, the password form, "+
				"the one-time code step), the level step's settings (level 2, maximum age 0), or the sign-in "+
				"levels (acr.loa.map: meho-approve is level 2, no other name has level 2, the client has no own map), "+
				"or turns off direct grant and device grant on the client "+s.Client+"; "+
				"then runs keycloak.authflow.ensure_approval_flow; see "+approvalFlowDocs))
	case api.ApprovalSignInStatusStateNotChecked:
		hint := ""
		if detail == "no_right_to_read_login_flows" {
			hint = "give the backplane's Keycloak admin client the realm-management role view-realm " +
				"(the built-in Keycloak: manage-realm); see " + approvalFlowDocs
		}
		r.add(authed(approvalSignInCheckName, doctorWarn, "",
			"the backplane could not check the approval sign-in: "+detail, hint))
	default:
		r.add(authed(approvalSignInCheckName, doctorWarn, "",
			fmt.Sprintf("unknown state %q from the backplane: %s", s.State, detail), ""))
	}
}

// secondAdminCheckName names the doctor line for the number of platform
// admins who could approve a change of rights in MEHO's own login realm.
const secondAdminCheckName = "second admin"

// secondAdminWarning is the warning when the tenant has no platform admin.
const secondAdminWarning = "No platform admin in this tenant: nobody can approve a change of rights " +
	"in MEHO's own login realm."

// secondAdminFix is the fix for that warning. MEHO counts only the platform
// admins who get the rights from a group, so the fix names the group.
const secondAdminFix = "add a person to the Keycloak group " + keycloak.PlatformAdminGroupName +
	"; MEHO counts only the platform admins who get the rights from a group"

// secondAdminNote is the plain line for one platform admin. One is enough:
// the platform admin who asked for a change of rights may approve it.
const secondAdminNote = "1 platform admin in this tenant; one is enough to approve changes of rights. " +
	"A second platform admin is good practice, in case the first one loses access."

// addSecondAdminCheck adds one line with the number of platform admins of
// the tenant. It reads GET /api/v1/tenants/platform-admins, which only an
// Admin or a platform admin may call. In MEHO's own login realm, in master
// and in the target's admin realm, only a platform admin approves a change
// of rights, so zero platform admins is a warning. One is enough: the
// platform admin who asked may approve, so one gives a plain note. A caller who may
// not read the number gets a "not checked" line. A count that is not known,
// and a backplane without the route, give no line.
func addSecondAdminCheck(ctx context.Context, r *doctorReport, client *api.AuthedClient) {
	resp, err := client.GetPlatformAdminsApiV1TenantsPlatformAdminsGetWithResponse(ctx, nil)
	switch {
	case err != nil:
		r.add(authed(secondAdminCheckName, doctorWarn, "", "cannot check the platform admins: "+err.Error(), ""))
	case resp.JSON200 != nil:
		addSecondAdminResult(r, resp.JSON200.PlatformAdmins)
	case resp.StatusCode() == http.StatusForbidden:
		r.add(authed(secondAdminCheckName, doctorSkip, "", "not checked: needs an admin login", ""))
	case resp.StatusCode() == http.StatusNotFound:
	default:
		r.add(authed(secondAdminCheckName, doctorWarn, "",
			fmt.Sprintf("cannot check the platform admins: HTTP %d", resp.StatusCode()), ""))
	}
}

// addSecondAdminResult turns the number of platform admins into the line.
func addSecondAdminResult(r *doctorReport, count *int) {
	if count == nil {
		return
	}
	if *count <= 0 {
		r.add(authed(secondAdminCheckName, doctorWarn, "", secondAdminWarning, secondAdminFix))
		return
	}
	if *count == 1 {
		r.add(authed(secondAdminCheckName, doctorOK, "", secondAdminNote, ""))
		return
	}
	r.add(authed(secondAdminCheckName, doctorOK, "",
		fmt.Sprintf("%d platform admins in this tenant", *count), ""))
}
