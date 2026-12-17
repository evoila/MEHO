// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
)

// runsTouchHelp is the part of `meho approvals runs approve --help` that
// explains the hand-over to the passkey touch (#6220).
const runsTouchHelp = "When the server setting APPROVAL_PRESENCE_TOUCH is required and " +
	"the list holds a dangerous operation, MEHO approves the list only with a " +
	"passkey touch in the web console. Then approve does not open the approval " +
	"sign-in. It prints a 6-character match code, a link to the run approval " +
	"page of the web console and the same link as a QR code, and opens the link " +
	"in your browser when it can. Open the link on any device where you are " +
	"signed in to the console, check that the page shows the same match code, and " +
	"touch your passkey. approve waits and asks MEHO every 3 seconds, at most " +
	"until the link has ended plus one minute, then prints how the run approval " +
	"ended. It exits non-zero when the list was not approved. With --no-wait it " +
	"prints the link and exits. A list with only safe and caution operations " +
	"keeps the approval sign-in."

// requestRunTouchLink asks MEHO for the touch link of one run approval. nil
// with no error means the list needs no touch, as for requestTouchLink.
func requestRunTouchLink(ctx context.Context, client *api.AuthedClient, backplaneURL string, id uuid.UUID) (*touchLink, error) {
	return askTouchLink(ctx, client, backplaneURL, "run_approval_not_found", func() (touchLinkAnswer, error) {
		resp, err := client.MakeRunApprovalTouchLinkApiV1ServicePrincipalsRunApprovalsRunApprovalIdTouchLinkPostWithResponse(ctx, id, nil)
		if err != nil {
			return touchLinkAnswer{}, err
		}
		return touchLinkAnswer{resp.StatusCode(), resp.Body, resp.JSON200}, nil
	})
}

// runTouchOutcome is how the hand-over of a run approval ended.
type runTouchOutcome struct {
	// run is the run approval as MEHO has it at the end. nil with --no-wait.
	run *api.RunApprovalRead
	// notApproved says why the list is not approved; "" when it is.
	notApproved string
}

// runTouchFirst hands the approve of a run approval over to the touch link
// when MEHO needs a touch for it. The bool is false when no touch is
// needed: the caller approves with the approval sign-in. With required
// (MEHO already answered touch_required), a missing link is an error,
// never a reason to approve another way.
func runTouchFirst(
	cmd *cobra.Command,
	client *api.AuthedClient,
	backplaneURL string,
	id uuid.UUID,
	noWait, required bool,
) (*runTouchOutcome, bool, error) {
	ctx := cmd.Context()
	link, err := requestRunTouchLink(ctx, client, backplaneURL, id)
	if err != nil {
		return nil, true, err
	}
	if link == nil {
		if required {
			return nil, true, errTouchGaveNoLink
		}
		return nil, false, nil
	}
	w := cmd.ErrOrStderr()
	fmt.Fprintln(w, "This run approval lists a dangerous operation and needs your passkey. Approve it in the web console:")
	printTouchLink(w, link)
	if err := openTouchBrowser(link.URL); err == nil {
		fmt.Fprintln(w, "The link is open in your browser. You can also use it on another device.")
	}
	if noWait {
		fmt.Fprintln(w, "Not waiting (--no-wait). Check it with `meho approvals runs show "+id.String()+"`.")
		return &runTouchOutcome{}, true, nil
	}
	fmt.Fprintln(w, "Waiting for the passkey touch ... Press Ctrl-C to stop; the link still works until it ends.")
	out, err := waitForRunTouch(ctx, client, id, time.Now().Add(link.Lifetime+touchWaitExtra))
	return out, true, err
}

// waitForRunTouch reads the run approval every touchPollDelay until it
// is no longer pending or deadline has passed. A failed read is tried
// again, up to maxWaitFailures in a row. The deadline holds for the whole
// wait, also for a read that hangs; a read that hangs past it ends the wait
// as not known, never as still waiting.
func waitForRunTouch(ctx context.Context, client *api.AuthedClient, id uuid.UUID, deadline time.Time) (*runTouchOutcome, error) {
	pollCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	failures := 0
	// pending is the last read when it worked and showed the list still
	// waiting; nil when the last read failed.
	var pending *api.RunApprovalRead
	for reads := 1; ; reads++ {
		timer := time.NewTimer(touchPollDelay(reads))
		select {
		case <-pollCtx.Done():
			timer.Stop()
			return runTouchWaitEnded(ctx, id, pending)
		case <-timer.C:
		}
		run, err := fetchRunApproval(pollCtx, client, id)
		if err != nil || run == nil || run.Id != id || run.Status == "" {
			// A read that did not work, also one cut off by the deadline,
			// leaves the CLI not knowing how the list ended: an earlier
			// pending read no longer counts.
			pending = nil
			if pollCtx.Err() != nil {
				return runTouchWaitEnded(ctx, id, nil)
			}
			failures++
			if failures >= maxWaitFailures {
				if err == nil {
					err = touchError("MEHO sent a run approval the CLI cannot read. Check it with " +
						"`meho approvals runs show " + id.String() + "`")
				}
				return nil, err
			}
			continue
		}
		failures = 0
		switch run.Status {
		case api.RunApprovalReadStatusApproved:
			return &runTouchOutcome{run: run}, nil
		case api.RunApprovalReadStatusPending:
			pending = run
		default:
			return &runTouchOutcome{run: run, notApproved: fmt.Sprintf(
				"the run approval is %s, not approved", output.SafeText(string(run.Status)))}, nil
		}
	}
}

// runTouchWaitEnded is how the wait ends at its deadline or on Ctrl-C.
// When the last read did not work, the CLI does not know how the list
// ended, so it is an error.
func runTouchWaitEnded(ctx context.Context, id uuid.UUID, pending *api.RunApprovalRead) (*runTouchOutcome, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if pending == nil {
		return nil, touchError("the touch link ended and MEHO did not answer with the run approval, so the " +
			"CLI does not know if it was approved. Check it with `meho approvals runs show " + id.String() + "`")
	}
	return &runTouchOutcome{run: pending, notApproved: "the touch link ended and the run approval " +
		"still waits. Nothing was approved. Run the command again for a new link"}, nil
}

// finishRunTouch prints how the hand-over ended. A list that was not
// approved, or a link that ended, exits non-zero.
func finishRunTouch(cmd *cobra.Command, backplaneURL string, out *runTouchOutcome, err error, jsonOut bool) error {
	var te touchError
	if errors.As(err, &te) {
		return output.RenderError(cmd.ErrOrStderr(), output.Unexpected(te.Error()), jsonOut)
	}
	if err != nil {
		return routeRunsError(cmd, backplaneURL, err, jsonOut)
	}
	if out.run == nil {
		return nil // --no-wait: the link is printed.
	}
	if jsonOut {
		if perr := output.PrintJSON(cmd.OutOrStdout(), out.run); perr != nil {
			return perr
		}
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "run approval %s → %s\n", out.run.Id, output.SafeText(string(out.run.Status)))
	}
	if out.notApproved != "" {
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected("MEHO did not approve: "+out.notApproved+"."), jsonOut)
	}
	return nil
}
