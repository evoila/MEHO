// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"errors"
	"net/http"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
)

// approveRightsHelp is the part of `meho approvals approve --help` that
// explains who may approve (#3329). The server decides; the CLI only
// shows its answer.
const approveRightsHelp = "Who may approve: an Operator approves up to dangerous, " +
	"also their own change. An Admin and a Platform Admin approve every level. " +
	"A stricter stored policy can ask for a higher role. When you approve your own " +
	"change, approve prints a self-approval line, and the audit " +
	"log records the self-approval. MEHO " +
	"refuses an approval you may not make (403); approve then prints " +
	"MEHO's reason as it is. meho approvals list and show say for each " +
	"request whether you may approve it. " + approveWebHint

// approveWebHint ends every approve refusal (403) and the help text.
const approveWebHint = "The web interface is the normal place to approve: " +
	"it shows for each request whether you may approve it."

// Reasons the server sends in may_approve_reason (#3329).
const (
	reasonOK               = "ok"
	reasonOwnChange        = "own_change"
	reasonWrongGroup       = "wrong_group"
	reasonRoleTooLow       = "role_too_low"
	reasonRightsChange     = "rights_change"
	reasonNoApprovalAccess = "no_approval_access"
	reasonNotAPerson       = "not_a_person"
	reasonNotPending       = "not_pending"
)

// roleMayNotApproveLevel is the reason of a refusal by the approve rule,
// for the show view. It holds for the default table and for a stricter
// entry of the policy of the install or the tenant.
const roleMayNotApproveLevel = "your role may not approve a change at this risk level " +
	"(the policy of this install or tenant sets the role that may)"

// Approval rules the server sends in approval_rule after an approve.
const (
	ruleSAOperatorSelf = "sa_operator_self_approval"
	ruleBreakGlassSelf = "break_glass_self_approval"
)

// selfApprovalLine returns the line approve prints after a
// self-approval, or "" for any other decision. It reads the rule the
// server used (approval_rule on the /decide answer).
func selfApprovalLine(resp *api.DecideResponseBody) string {
	if resp == nil || resp.SelfApproved == nil || !*resp.SelfApproved || resp.ApprovalRule == nil {
		return ""
	}
	switch *resp.ApprovalRule {
	case ruleSAOperatorSelf:
		return "self-approved as a MEHO-Admin: this is your own change, recorded in the audit log"
	case ruleBreakGlassSelf:
		return "self-approved because APPROVAL_ALLOW_SELF_APPROVAL is on: this is your own change, recorded in the audit log"
	default:
		return "self-approved: this is your own change, recorded in the audit log"
	}
}

// routeApproveError is routeRequestError for an approve. A 403 prints
// the server's text as it is, followed by approveWebHint.
func routeApproveError(cmd *cobra.Command, backplaneURL string, err error, jsonOut bool) error {
	var he *httpResponseError
	if errors.As(err, &he) && he.statusCode == http.StatusForbidden {
		return output.RenderError(cmd.ErrOrStderr(),
			output.InsufficientRole(trimmedBody(he.body)+" "+approveWebHint),
			jsonOut,
		)
	}
	return routeRequestError(cmd, backplaneURL, err, jsonOut)
}

// approveRightLabel is the one-word APPROVE value of the list table:
// "yes", "yes:own_change", "no:<reason>", or "-" for a request that is
// not pending or a server that sent no answer.
func approveRightLabel(may *bool, reason *string) string {
	if may == nil || reason == nil || *reason == reasonNotPending {
		return "-"
	}
	if *may {
		if *reason == reasonOK {
			return "yes"
		}
		return "yes:" + *reason
	}
	return "no:" + *reason
}

// approveRightText is the "May approve" line of the show view: yes or
// no, with the server's reason in plain words. "" when the server sent
// no answer.
func approveRightText(may *bool, reason *string) string {
	if may == nil || reason == nil {
		return ""
	}
	if *may {
		if *reason == reasonOwnChange {
			return "yes, your own change (a self-approval, recorded in the audit log)"
		}
		return "yes"
	}
	// The server decides with one approve rule: the role, the risk level
	// and the stricter entries of the stored policy files. The reason
	// names no fixed level or group, so it also fits a stricter policy.
	switch *reason {
	case reasonOwnChange:
		return "no, it is your own change, and " + roleMayNotApproveLevel
	case reasonWrongGroup:
		return "no, " + roleMayNotApproveLevel
	case reasonRoleTooLow:
		return "no, the operation needs a higher role than yours"
	case reasonRightsChange:
		return "no, it is a change of rights: your role may not approve it, or it needs a click in the web console"
	case reasonNoApprovalAccess:
		return "no, your role cannot decide approval requests"
	case reasonNotAPerson:
		return "no, only a person can approve"
	case reasonNotPending:
		return "no, the request is not pending"
	default:
		return "no (" + *reason + ")"
	}
}
