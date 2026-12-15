// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
)

// newConfirmGroupCmd returns the `meho connector confirm-group` command.
//
// CLI shape:
//
//	meho connector confirm-group <connector_id> <group_key> \
//	  (--as-suggested | --file <answers.json>) [--prefer <copy>] [--json] [--backplane <url>]
//
// Hits POST /api/v1/connectors/<connector_id>/groups/<group_key>/confirm-attributes.
// A person confirms the nine attributes of every imported operation of
// the group. tenant_admin role required; platform_admin for a built-in
// connector.
func newConfirmGroupCmd() *cobra.Command {
	var (
		asSuggested       bool
		filePath          string
		prefer            string
		jsonOut           bool
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "confirm-group <connector_id> <group_key>",
		Short: "Confirm the attributes of every imported operation of a group",
		Long: "confirm-group calls POST /api/v1/connectors/<connector_id>/groups/\n" +
			"<group_key>/confirm-attributes.\n\n" +
			"An operation imported from a vendor API file has nine attributes, for\n" +
			"example \"read or change\" and \"deletes\". A person confirms them, one\n" +
			"group at a time. MEHO stores them on each operation, and who confirmed\n" +
			"the group and when.\n\n" +
			"--as-suggested stores MEHO's suggestion. An operation that the import\n" +
			"says deletes is stored as a change that deletes and cannot be undone,\n" +
			"whatever its method (the import says so for every DELETE). For the\n" +
			"other operations: GET and HEAD read; every other method changes, with\n" +
			"no delete.\n" +
			"--as-suggested is refused (HTTP 400) when MEHO does not know whether\n" +
			"an operation of the group deletes: it was imported before MEHO stored\n" +
			"the import's delete decision. The refusal says how many operations\n" +
			"and names the first ten. The two ways out: import the API file again,\n" +
			"or send your own answers with --file.\n\n" +
			"--file <answers.json> sends your own answer: a JSON list with one\n" +
			"object per imported operation of the group, each with op_id and all\n" +
			"nine attributes (effect, credential, changes_rights, caller_address,\n" +
			"cannot_be_undone, runs_caller_code, turns_off_safeguard,\n" +
			"interrupts_service, deletes). A missing operation or attribute refuses\n" +
			"the whole request, and nothing is stored.\n\n" +
			"If the id matches more than one copy (a built-in connector, a\n" +
			"connector in your tenant, or your tenant's old copy under a former\n" +
			"product name), the command stops with an error that names them, and\n" +
			"confirms nothing. Pass --prefer tenant or --prefer builtin to pick one.\n" +
			"The old copy cannot be confirmed.\n\n" +
			"Only a person may confirm (a machine login is refused).\n\n" +
			"Role: tenant_admin (platform_admin for a built-in connector).",
		Args:          cobra.ExactArgs(2),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runConfirmGroup(cmd, confirmGroupOptions{
				ConnectorID:       args[0],
				GroupKey:          args[1],
				AsSuggested:       asSuggested,
				FilePath:          filePath,
				Prefer:            prefer,
				JSONOut:           jsonOut,
				BackplaneOverride: backplaneOverride,
			})
		},
	}
	cmd.Flags().BoolVar(&asSuggested, "as-suggested", false,
		"confirm MEHO's suggestion for every imported operation of the group")
	cmd.Flags().StringVar(&filePath, "file", "",
		"JSON file with one answer per imported operation of the group")
	cmd.Flags().StringVar(&prefer, "prefer", "", preferFlagUsage)
	cmd.Flags().BoolVar(&jsonOut, "json", false,
		"emit machine-readable JSON to stdout instead of the human summary")
	cmd.Flags().StringVar(&backplaneOverride, "backplane", "",
		"backplane URL to query (defaults to the URL recorded by the most recent `meho login`)")
	return cmd
}

type confirmGroupOptions struct {
	ConnectorID       string
	GroupKey          string
	AsSuggested       bool
	FilePath          string
	Prefer            string
	JSONOut           bool
	BackplaneOverride string
}

// confirmGroupBody builds the request body. A file's answers are sent as
// they are, so the backplane sees a missing attribute and refuses it.
func confirmGroupBody(opts confirmGroupOptions) ([]byte, error) {
	if opts.AsSuggested == (opts.FilePath != "") {
		return nil, errors.New("confirm-group needs exactly one of --as-suggested or --file")
	}
	if opts.AsSuggested {
		return []byte(`{"as_suggested":true}`), nil
	}
	raw, err := os.ReadFile(opts.FilePath)
	if err != nil {
		return nil, fmt.Errorf("read --file: %w", err)
	}
	var answers []json.RawMessage
	if err := json.Unmarshal(raw, &answers); err != nil {
		return nil, fmt.Errorf("--file must hold a JSON list of answers: %w", err)
	}
	return json.Marshal(map[string][]json.RawMessage{"operations": answers})
}

func runConfirmGroup(cmd *cobra.Command, opts confirmGroupOptions) error {
	if err := checkPreferFlag(cmd, opts.Prefer, opts.JSONOut); err != nil {
		return err
	}
	body, err := confirmGroupBody(opts)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), output.Unexpected(err.Error()), opts.JSONOut)
	}
	backplaneURL, err := resolveBackplane(opts.BackplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), classifyBackplaneError(err), opts.JSONOut)
	}
	result, err := postConfirmGroup(cmd.Context(), backplaneURL, opts.ConnectorID, opts.GroupKey, opts.Prefer, body)
	if err != nil {
		var he *httpResponseError
		if errors.As(err, &he) {
			return renderHTTPStatus(cmd, backplaneURL, he.statusCode, he.body, opts.JSONOut)
		}
		return renderRequestError(cmd, backplaneURL, err, opts.JSONOut)
	}
	if opts.JSONOut {
		return output.PrintJSON(cmd.OutOrStdout(), result)
	}
	printConfirmGroupResult(cmd.OutOrStdout(), result)
	return nil
}

// postConfirmGroup sends the confirm. A non-empty prefer ("tenant",
// "builtin" or "legacy") is sent as ?prefer=.
func postConfirmGroup(
	ctx context.Context,
	backplaneURL, connectorID, groupKey, prefer string,
	body []byte,
) (*api.ConfirmGroupAttributesResponse, error) {
	authed, err := newAuthedClient(ctx, backplaneURL)
	if err != nil {
		return nil, err
	}
	params := &api.ConfirmGroupAttributesEndpointApiV1ConnectorsConnectorIdGroupsGroupKeyConfirmAttributesPostParams{}
	if prefer != "" {
		p := api.ConfirmGroupAttributesEndpointApiV1ConnectorsConnectorIdGroupsGroupKeyConfirmAttributesPostParamsPrefer(prefer)
		params.Prefer = &p
	}
	resp, err := retryOn401(ctx, authed,
		func(ctx context.Context) (*api.ConfirmGroupAttributesEndpointApiV1ConnectorsConnectorIdGroupsGroupKeyConfirmAttributesPostResponse, error) {
			return authed.ConfirmGroupAttributesEndpointApiV1ConnectorsConnectorIdGroupsGroupKeyConfirmAttributesPostWithBodyWithResponse(
				ctx,
				connectorID,
				groupKey,
				params,
				"application/json",
				bytes.NewReader(body),
			)
		},
		func(r *api.ConfirmGroupAttributesEndpointApiV1ConnectorsConnectorIdGroupsGroupKeyConfirmAttributesPostResponse) int {
			return r.StatusCode()
		},
	)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, &httpResponseError{statusCode: resp.StatusCode(), body: resp.Body}
	}
	if resp.JSON200 == nil {
		return nil, fmt.Errorf("confirm-group returned HTTP 200 with no JSON body")
	}
	return resp.JSON200, nil
}

func printConfirmGroupResult(w io.Writer, r *api.ConfirmGroupAttributesResponse) {
	fmt.Fprintf(w, "confirm-group %s %s — confirmed %d operation(s), by %s at %s\n",
		r.ConnectorId, r.GroupKey, r.OperationsConfirmed, r.AttributesConfirmedBy,
		r.AttributesConfirmedAt.UTC().Format("2006-01-02 15:04 UTC"))
}
