// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package targets

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/backplane"
	"github.com/evoila/meho/cli/internal/dispatch"
	"github.com/evoila/meho/cli/internal/output"
)

// The two commands for the "high risk" mark of a target:
//
//   - meho targets mark-high-risk <name, alias or id>
//     -> targets.mark_high_risk
//   - meho targets unmark-high-risk <name, alias or id> --reason <text>
//     -> targets.unmark_high_risk
//
// Both operations are on the destructive risk level. The backplane accepts
// such a call only with the preview_hash of a preview of the same call, so
// each command previews first and then sends the call with that hash. The
// call never runs at once: it waits for approval, and the command prints
// the id of the approval request.
//
// The operations name the target by its id. The command reads the target
// first (GET /api/v1/targets/{name}) and sends the id it got.

// registryConnectorID is the connector of the targets.* operations.
const registryConnectorID = "targets-registry-1.x"

const (
	markHighRiskOpID   = "targets.mark_high_risk"
	unmarkHighRiskOpID = "targets.unmark_high_risk"
)

// highRiskExitCodes is the exit-code part of both help texts.
const highRiskExitCodes = "Exit codes: 0=waiting for approval, 1=refused or error, " +
	"2=auth_expired, 3=unreachable, 4=unexpected, 5=insufficient_role."

func newMarkHighRiskCmd() *cobra.Command {
	var (
		jsonOut           bool
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "mark-high-risk <name, alias or id>",
		Short: "Ask to mark a target as high risk (waits for approval)",
		Long: "mark-high-risk asks for targets.mark_high_risk. On a high-risk " +
			"target, a call that changes rights, or that stores or makes a " +
			"credential, needs an Admin to approve it.\n\n" +
			"You need the tenant_admin role to ask. The request waits until an " +
			"Admin approves it; nothing changes before that. The command prints " +
			"the id of the approval request.\n\n" +
			highRiskExitCodes,
		Example:       "  meho targets mark-high-risk <target-name>",
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runHighRisk(cmd, args[0], markHighRiskOpID, nil, jsonOut, backplaneOverride)
		},
	}
	bindHighRiskFlags(cmd, &jsonOut, &backplaneOverride)
	return cmd
}

func newUnmarkHighRiskCmd() *cobra.Command {
	var (
		reason            string
		jsonOut           bool
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "unmark-high-risk <name, alias or id>",
		Short: "Ask to take the high risk mark off a target (waits for a Platform Admin)",
		Long: "unmark-high-risk asks for targets.unmark_high_risk, with a " +
			"written reason.\n\n" +
			"Only a Platform Admin may ask, and only a Platform Admin approves " +
			"the request, in the web console. MEHO refuses the request for one " +
			"of its own components (for example its secret store) and for a " +
			"Keycloak target. Nothing changes before the approval. The command " +
			"prints the id of the approval request.\n\n" +
			highRiskExitCodes,
		Example:       "  meho targets unmark-high-risk <target-name> --reason \"<why the mark is not needed>\"",
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(reason) == "" {
				return output.RenderError(cmd.ErrOrStderr(),
					output.Unexpected("--reason is required: say why the mark is taken off"), jsonOut)
			}
			params := map[string]any{"reason": strings.TrimSpace(reason)}
			return runHighRisk(cmd, args[0], unmarkHighRiskOpID, params, jsonOut, backplaneOverride)
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "",
		"why the mark is taken off, in plain words (required; never a secret)")
	bindHighRiskFlags(cmd, &jsonOut, &backplaneOverride)
	return cmd
}

func bindHighRiskFlags(cmd *cobra.Command, jsonOut *bool, backplaneOverride *string) {
	cmd.Flags().BoolVar(jsonOut, "json", false,
		"emit the full OperationResult envelope as JSON")
	cmd.Flags().StringVar(backplaneOverride, "backplane", "",
		"backplane URL the target lives in (defaults to the URL recorded by `meho login`)")
}

// runHighRisk reads the target to get its id, previews the call and sends
// it with the preview hash. extra holds the params next to target_id.
func runHighRisk(
	cmd *cobra.Command,
	query, opID string,
	extra map[string]any,
	jsonOut bool,
	backplaneOverride string,
) error {
	if strings.TrimSpace(query) == "" {
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected("a non-empty <name, alias or id> argument is required"), jsonOut)
	}
	backplaneURL, err := backplane.Resolve(backplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), backplane.ClassifyError(err), jsonOut)
	}
	resp, err := getTarget(cmd.Context(), backplaneURL, query)
	if err != nil {
		return renderRequestError(cmd, backplaneURL, err, jsonOut)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return renderHTTPStatus(cmd, backplaneURL, resp.StatusCode(), resp.Body, jsonOut)
	}
	params := map[string]any{"target_id": resp.JSON200.Id.String()}
	for key, value := range extra {
		params[key] = value
	}
	conn := dispatch.New(registryConnectorID)
	r, p, err := conn.PreviewAndCall(cmd.Context(), backplaneURL, opID, "", params)
	if err != nil {
		var apiErr *dispatch.APIResponseError
		if errors.As(err, &apiErr) {
			return renderHTTPStatus(cmd, backplaneURL, apiErr.StatusCode, []byte(apiErr.Body), jsonOut)
		}
		return renderRequestError(cmd, backplaneURL, err, jsonOut)
	}
	if r == nil {
		return conn.RenderPreviewFailure(cmd, opID, p, jsonOut)
	}
	if !jsonOut && r.Status == dispatch.StatusAwaitingApproval {
		fmt.Fprintf(cmd.OutOrStdout(), "target: %s (%s)\n",
			output.SafeText(resp.JSON200.Name), resp.JSON200.Id.String())
	}
	return conn.Render(cmd, opID, r, jsonOut, nil)
}
