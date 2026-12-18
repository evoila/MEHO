// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
	"github.com/evoila/meho/cli/internal/privatefile"
)

// The format name and version of the setup file this CLI writes. An answer
// with another name or version is not a setup file it knows.
const (
	setupFileFormat  = "meho-connector-setup"
	setupFileVersion = 1
)

// newExportCmd returns the `meho connector export` command.
//
// CLI shape:
//
//	meho connector export <connector_id> [-o file] [--prefer tenant|builtin|legacy] [--backplane <url>]
//
// Hits GET /api/v1/connectors/<connector_id>/setup-file, checks that the
// answer is a setup file, and writes it as the backplane sent it, byte for
// byte. Operator role suffices.
func newExportCmd() *cobra.Command {
	var (
		outFile           string
		prefer            string
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "export <connector_id>",
		Short: "Write the setup file of an imported connector",
		Long: "export calls GET /api/v1/connectors/<connector_id>/setup-file.\n\n" +
			"The setup file holds what people added to an imported connector\n" +
			"after the import: the groups and their texts, and per imported\n" +
			"operation its group, its texts for agents, its category and labels,\n" +
			"a stricter risk level or approval, its on/off state and its nine\n" +
			"attributes. It holds the SHA-256 checksum of the API file, not the\n" +
			"API file itself. On the other MEHO, upload the vendor's API file\n" +
			"next to the setup file.\n\n" +
			"The file holds no tenant id, no login id of a person, no target,\n" +
			"no credential, no secret path and no address of the API file.\n" +
			"The same connector state gives the same file, byte for byte.\n\n" +
			"The texts for agents are in the file only for a tenant admin; for\n" +
			"an operator the file leaves them out and says so in left_out.\n\n" +
			"The command first checks that the answer is a setup file (its\n" +
			"format name and version). Any other answer is an error, and no\n" +
			"file is written. With -o the file is written as a private file\n" +
			"that replaces an earlier one only when it is complete. Without -o\n" +
			"the file goes to stdout.\n\n" +
			"MEHO refuses the export when a text of the file holds a value of\n" +
			"this install (an API file address, the tenant id, a login id, the\n" +
			"name, id or secret path of a target) or what looks like a\n" +
			"credential. The error names the operation or group and the field;\n" +
			"correct that text and export again.\n\n" +
			"Role: operator.",
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runExport(cmd, exportOptions{
				ConnectorID:       args[0],
				OutFile:           outFile,
				Prefer:            prefer,
				BackplaneOverride: backplaneOverride,
			})
		},
	}
	cmd.Flags().StringVarP(&outFile, "output", "o", "",
		"write the setup file to this file instead of stdout")
	cmd.Flags().StringVar(&prefer, "prefer", "", preferFlagUsage)
	cmd.Flags().StringVar(&backplaneOverride, "backplane", "",
		"backplane URL to query (defaults to the URL recorded by the most recent `meho login`)")
	return cmd
}

type exportOptions struct {
	ConnectorID       string
	OutFile           string
	Prefer            string
	BackplaneOverride string
}

func runExport(cmd *cobra.Command, opts exportOptions) error {
	if err := checkPreferFlag(cmd, opts.Prefer, false); err != nil {
		return err
	}
	backplaneURL, err := resolveBackplane(opts.BackplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), classifyBackplaneError(err), false)
	}
	content, err := getSetupFile(cmd.Context(), backplaneURL, opts.ConnectorID, opts.Prefer)
	if err != nil {
		var he *httpResponseError
		if errors.As(err, &he) {
			return renderHTTPStatus(cmd, backplaneURL, he.statusCode, he.body, false)
		}
		return renderRequestError(cmd, backplaneURL, err, false)
	}
	if err := checkSetupFile(content); err != nil {
		return output.RenderError(cmd.ErrOrStderr(), output.Unexpected(err.Error()), false)
	}
	if opts.OutFile == "" {
		_, err = cmd.OutOrStdout().Write(content)
		return err
	}
	if err := privatefile.Write(opts.OutFile, content); err != nil {
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected(privatefile.StdoutHint(opts.OutFile, err, "-o")), false)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "wrote the setup file of %s to %s\n", opts.ConnectorID, opts.OutFile)
	return nil
}

// checkSetupFile returns an error when content is not a JSON object with the
// format name and version of a setup file, for example a sign-in page that a
// proxy sent with status 200.
func checkSetupFile(content []byte) error {
	var head struct {
		Format        string `json:"format"`
		FormatVersion int    `json:"format_version"`
	}
	if err := json.Unmarshal(content, &head); err != nil {
		return fmt.Errorf("the backplane did not send a setup file: the answer is not a JSON object (%v)", err)
	}
	if head.Format != setupFileFormat || head.FormatVersion != setupFileVersion {
		return fmt.Errorf("the backplane did not send a setup file: want format %q version %d, got %q version %d",
			setupFileFormat, setupFileVersion, head.Format, head.FormatVersion)
	}
	return nil
}

// getSetupFile returns the raw bytes of the setup file, so the file on disk
// is the one the backplane wrote (its checksum stays the same).
func getSetupFile(ctx context.Context, backplaneURL, connectorID, prefer string) ([]byte, error) {
	authed, err := newAuthedClient(ctx, backplaneURL)
	if err != nil {
		return nil, err
	}
	params := &api.GetSetupFileEndpointApiV1ConnectorsConnectorIdSetupFileGetParams{}
	if prefer != "" {
		p := api.GetSetupFileEndpointApiV1ConnectorsConnectorIdSetupFileGetParamsPrefer(prefer)
		params.Prefer = &p
	}
	resp, err := retryOn401(ctx, authed,
		func(ctx context.Context) (*api.GetSetupFileEndpointApiV1ConnectorsConnectorIdSetupFileGetResponse, error) {
			return authed.GetSetupFileEndpointApiV1ConnectorsConnectorIdSetupFileGetWithResponse(
				ctx, connectorID, params,
			)
		},
		func(r *api.GetSetupFileEndpointApiV1ConnectorsConnectorIdSetupFileGetResponse) int {
			return r.StatusCode()
		},
	)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, &httpResponseError{statusCode: resp.StatusCode(), body: resp.Body}
	}
	return resp.Body, nil
}
