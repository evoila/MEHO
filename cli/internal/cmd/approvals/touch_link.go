// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/skip2/go-qrcode"
	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
	"github.com/evoila/meho/cli/internal/output"
)

// touchHelp is the part of `meho approvals approve --help` that explains
// the hand-over to the passkey touch (#6217).
const touchHelp = "When MEHO needs a passkey touch for a dangerous or " +
	"destructive request (the server setting APPROVAL_PRESENCE_TOUCH is " +
	"required), approve does not open the approval sign-in for it. It " +
	"prints the request, a 6-character match code, a link to the touch " +
	"page of the web console and the same link as a QR code. It opens the " +
	"link in your browser when it can. Open the link on any device where " +
	"you are signed in to the console (a phone works well), check that the " +
	"page shows the same match code, type a reason there if you want one, " +
	"and touch your passkey. --reason is not sent with the link. approve " +
	"waits and asks MEHO every 3 seconds, at most until the link has ended " +
	"plus one minute, then prints how the request ended. It exits non-zero " +
	"when the request was not approved: it was rejected, someone else " +
	"decided it, or the link ended. With --no-wait (one id only) it prints " +
	"the link and exits. With several ids and with --in-order, each such " +
	"request gets its own link, in order. Safe and caution requests keep " +
	"the approval sign-in."

// touchPollInterval is how long approve waits between two reads of a
// request that waits for its passkey touch. A variable so tests can make
// it short.
var touchPollInterval = 3 * time.Second

// touchPollDelay is how long approve waits before read number n (1 is the
// first) of the wait for a passkey touch. A variable so tests can stop the
// reads at a known point.
var touchPollDelay = func(int) time.Duration { return touchPollInterval }

// touchWaitExtra is how long approve waits after the link has ended: the
// person may have touched just before the end.
var touchWaitExtra = 60 * time.Second

// openTouchBrowser opens the touch link. A package variable so tests do
// not open a browser.
var openTouchBrowser = auth.OpenSystemBrowser

// lowerLevels are the risk levels whose approve never needs a passkey
// touch. A request with no level, or a level the CLI does not know, counts
// as destructive, as on the server.
var lowerLevels = map[string]bool{"safe": true, "caution": true}

// mayNeedTouch reports whether an approve of a request at level can need a
// passkey touch. Only the server knows for sure; it is asked then.
func mayNeedTouch(level string) bool {
	return !lowerLevels[level]
}

// levelOf is the risk level of a request, or "" when it has none.
func levelOf(d *api.ApprovalRequestView) string {
	level, _ := d.ProposedEffect["safety_level"].(string)
	return level
}

// touchLink is the answer of POST /api/v1/approvals/{id}/touch-link.
type touchLink struct {
	URL       string
	MatchCode string
	Lifetime  time.Duration
}

// touchError is an error of the hand-over that is neither an HTTP answer
// nor a network failure. It is shown as it is.
type touchError string

func (e touchError) Error() string { return string(e) }

// errTouchGaveNoLink is the error when MEHO asked for a passkey touch but
// would not give a link for it.
const errTouchGaveNoLink = touchError("MEHO asks for a passkey touch for this request but gave no " +
	"link for it. Nothing was approved. Approve it in the web console")

// routeTouchError renders an error of the hand-over.
func routeTouchError(cmd *cobra.Command, backplaneURL string, err error, jsonOut bool) error {
	var te touchError
	if errors.As(err, &te) {
		return output.RenderError(cmd.ErrOrStderr(), output.Unexpected(te.Error()), jsonOut)
	}
	return routeApproveError(cmd, backplaneURL, err, jsonOut)
}

// isTouchRequired reports whether err is MEHO's 401 touch_required: the
// approve needs a passkey touch in the web console.
func isTouchRequired(err error) bool {
	var he *httpResponseError
	return errors.As(err, &he) && he.statusCode == http.StatusUnauthorized && touchRequiredBody(he.body)
}

// touchRequiredBody reports whether a 401 body is the touch_required answer.
func touchRequiredBody(body []byte) bool {
	var parsed struct {
		Detail struct {
			Detail string `json:"detail"`
		} `json:"detail"`
	}
	return json.Unmarshal(body, &parsed) == nil && parsed.Detail.Detail == "touch_required"
}

// requestTouchLink asks MEHO for the touch link of one request. nil with
// no error means no touch is needed: MEHO answered touch_not_required, or
// it is a MEHO without the route (it answers 404 or 405 with no request
// error). Every other answer is an error, so the run stops.
func requestTouchLink(ctx context.Context, client *api.AuthedClient, backplaneURL string, id uuid.UUID) (*touchLink, error) {
	return askTouchLink(ctx, client, backplaneURL, "approval_request_not_found", func() (touchLinkAnswer, error) {
		resp, err := client.MakeApprovalTouchLinkApiV1ApprovalsRequestIdTouchLinkPostWithResponse(ctx, id, nil)
		if err != nil {
			return touchLinkAnswer{}, err
		}
		return touchLinkAnswer{resp.StatusCode(), resp.Body, resp.JSON200}, nil
	})
}

// touchLinkAnswer is the answer of a touch-link route.
type touchLinkAnswer struct {
	status int
	body   []byte
	link   *api.TouchLinkView
}

// askTouchLink posts to a touch-link route once, and once more after a
// token refresh on 401. notFound is the detail of MEHO's 404 for an id it
// does not know; a 404 without it is a MEHO without the route.
func askTouchLink(
	ctx context.Context,
	client *api.AuthedClient,
	backplaneURL, notFound string,
	post func() (touchLinkAnswer, error),
) (*touchLink, error) {
	resp, err := post()
	if err != nil {
		return nil, err
	}
	if resp.status == http.StatusUnauthorized {
		if rerr := client.Refresh(ctx); rerr != nil {
			return nil, rerr
		}
		if resp, err = post(); err != nil {
			return nil, err
		}
	}
	switch {
	case resp.status == http.StatusOK && resp.link != nil:
		return newTouchLink(backplaneURL, resp.link)
	case resp.status == http.StatusConflict && strings.Contains(string(resp.body), `"touch_not_required"`):
		return nil, nil
	case (resp.status == http.StatusNotFound || resp.status == http.StatusMethodNotAllowed) &&
		!strings.Contains(string(resp.body), notFound):
		return nil, nil
	}
	return nil, &httpResponseError{statusCode: resp.status, body: resp.body}
}

// maxTouchLinkSeconds is the longest link lifetime the CLI accepts: one
// day. A longer one is not a MEHO answer.
const maxTouchLinkSeconds = 86400

// errBadTouchLink is the error when the answer has no usable link.
const errBadTouchLink = touchError("MEHO sent a touch link the CLI cannot use. Nothing was approved. " +
	"Approve it in the web console")

// newTouchLink checks the answer: the link must be a page of the console
// (a path under /ui/) on the same server, and the match code and the
// lifetime must be there.
func newTouchLink(backplaneURL string, v *api.TouchLinkView) (*touchLink, error) {
	if v.MatchCode == "" || v.ExpiresInSeconds <= 0 || v.ExpiresInSeconds > maxTouchLinkSeconds {
		return nil, errBadTouchLink
	}
	base, err := url.Parse(backplaneURL)
	if err != nil {
		return nil, err
	}
	ref, err := url.Parse(v.TouchUrl)
	if err != nil || ref.Scheme != "" || ref.Host != "" || ref.User != nil {
		return nil, errBadTouchLink
	}
	resolved := base.ResolveReference(ref)
	// path.Clean catches dot segments that ResolveReference keeps, such
	// as an encoded "%2e%2e" that a browser would still follow.
	if resolved.Scheme != base.Scheme || resolved.Host != base.Host ||
		!strings.HasPrefix(resolved.Path, "/ui/") || path.Clean(resolved.Path) != resolved.Path {
		return nil, errBadTouchLink
	}
	return &touchLink{
		URL:       resolved.String(),
		MatchCode: v.MatchCode,
		Lifetime:  time.Duration(v.ExpiresInSeconds) * time.Second,
	}, nil
}

// touchOutcome is how a hand-over to the touch link ended.
type touchOutcome struct {
	// detail is the request as MEHO has it at the end. nil with --no-wait.
	detail *api.ApprovalRequestView
	// notApproved says why the request is not approved; "" when it is.
	notApproved string
}

// handOverToTouch prints the request card, the match code, the link and
// its QR code to w, opens the link in a browser when it can, and, unless
// noWait, waits until the request is decided or the link has ended.
func handOverToTouch(
	ctx context.Context,
	cmd *cobra.Command,
	client *api.AuthedClient,
	detail *api.ApprovalRequestView,
	link *touchLink,
	noWait bool,
	reason string,
) (*touchOutcome, error) {
	w := cmd.ErrOrStderr()
	showRequest(w, "This request needs your passkey. Approve it in the web console:", detail)
	printTouchLink(w, link)
	if reason != "" {
		fmt.Fprintln(w, "--reason is not sent with the link. Type the reason on the touch page.")
	}
	if err := openTouchBrowser(link.URL); err == nil {
		fmt.Fprintln(w, "The link is open in your browser. You can also use it on another device.")
	}
	if noWait {
		fmt.Fprintln(w, "Not waiting (--no-wait). Check the request with `meho approvals show "+detail.Id.String()+"`.")
		return &touchOutcome{}, nil
	}
	fmt.Fprintln(w, "Waiting for the passkey touch ... Press Ctrl-C to stop; the link still works until it ends.")
	return waitForTouch(ctx, client, detail.Id, time.Now().Add(link.Lifetime+touchWaitExtra))
}

// printTouchLink writes the match code in large letters, the link and the
// link as a QR code.
func printTouchLink(w io.Writer, link *touchLink) {
	code := output.SafeText(link.MatchCode)
	spaced := strings.Join(strings.Split(code, ""), "   ")
	bar := strings.Repeat("═", len([]rune(spaced))+6)
	fmt.Fprintf(w, "\nMatch code (the touch page must show the same code):\n\n")
	fmt.Fprintf(w, "  ╔%s╗\n  ║   %s   ║\n  ╚%s╝\n\n", bar, spaced, bar)
	fmt.Fprintf(w, "Touch link (good for %d seconds):\n  %s\n\n", int(link.Lifetime.Seconds()), output.SafeText(link.URL))
	if qr, err := qrcode.New(link.URL, qrcode.Medium); err == nil {
		fmt.Fprintln(w, qr.ToSmallString(false))
	}
}

// waitForTouch reads the request every touchPollDelay until it is no
// longer pending or deadline has passed. A failed read is tried again, up
// to maxWaitFailures in a row. The deadline holds for the whole wait,
// also for a read that hangs.
func waitForTouch(ctx context.Context, client *api.AuthedClient, id uuid.UUID, deadline time.Time) (*touchOutcome, error) {
	pollCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	failures := 0
	// pending is the last read when it worked and showed the request
	// still waiting; nil when the last read failed.
	var pending *api.ApprovalRequestView
	for reads := 1; ; reads++ {
		timer := time.NewTimer(touchPollDelay(reads))
		select {
		case <-pollCtx.Done():
			timer.Stop()
			return touchWaitEnded(ctx, id, pending)
		case <-timer.C:
		}
		detail, err := fetchDetail(pollCtx, client, id)
		if pollCtx.Err() != nil {
			// This read did not finish, so an earlier pending read no
			// longer says how the request stands.
			pending = nil
			return touchWaitEnded(ctx, id, pending)
		}
		if err != nil || detail == nil || detail.Id != id || !knownStatus(detail.Status) {
			pending = nil
			failures++
			if failures >= maxWaitFailures {
				if err == nil {
					err = touchError(noRequestRead)
				}
				return nil, err
			}
			continue
		}
		failures = 0
		if detail.Status != api.ApprovalRequestStatusPending {
			return &touchOutcome{detail: detail, notApproved: notApprovedText(detail)}, nil
		}
		pending = detail
	}
}

// touchWaitEnded is how the wait ends at its deadline or on Ctrl-C. When
// the last read did not work, the CLI does not know how the request
// ended, so it is an error.
func touchWaitEnded(ctx context.Context, id uuid.UUID, pending *api.ApprovalRequestView) (*touchOutcome, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if pending == nil {
		return nil, touchError("the touch link ended and MEHO did not answer with the request, so the CLI " +
			"does not know if it was approved. Check it with `meho approvals show " + id.String() + "`")
	}
	return &touchOutcome{detail: pending, notApproved: "the touch link ended and the request still " +
		"waits. Nothing was approved. Run the command again for a new link"}, nil
}

// notApprovedText says why a decided request is not approved; "" when it
// is approved.
func notApprovedText(d *api.ApprovalRequestView) string {
	if d.Status == api.ApprovalRequestStatusApproved {
		return ""
	}
	text := fmt.Sprintf("the request is %s, not approved", output.SafeText(string(d.Status)))
	if d.ReviewedBy != nil {
		text += " (decided by " + principalLabel(*d.ReviewedBy, d.ReviewedByName) + ")"
	}
	return text
}

// touchFirst hands the approve of a pending request over to the touch link
// when MEHO needs a touch for it. The bool is false when no touch is
// needed: the caller approves with the approval sign-in, as before.
func touchFirst(
	ctx context.Context,
	cmd *cobra.Command,
	client *api.AuthedClient,
	backplaneURL string,
	detail *api.ApprovalRequestView,
	noWait bool,
	reason string,
) (*touchOutcome, bool, error) {
	if !mayNeedTouch(levelOf(detail)) {
		return nil, false, nil
	}
	return touchAfter(ctx, cmd, client, backplaneURL, detail, noWait, reason, false)
}

// touchAfter asks for the touch link and hands over to it. With required
// (MEHO answered touch_required), a missing link is an error, never a
// reason to approve another way.
func touchAfter(
	ctx context.Context,
	cmd *cobra.Command,
	client *api.AuthedClient,
	backplaneURL string,
	detail *api.ApprovalRequestView,
	noWait bool,
	reason string,
	required bool,
) (*touchOutcome, bool, error) {
	link, err := requestTouchLink(ctx, client, backplaneURL, detail.Id)
	if err != nil {
		return nil, true, err
	}
	if link == nil {
		if required {
			return nil, true, errTouchGaveNoLink
		}
		return nil, false, nil
	}
	out, err := handOverToTouch(ctx, cmd, client, detail, link, noWait, reason)
	return out, true, err
}

// finishTouch prints how the hand-over of one request ended, the same way
// as an approve with the sign-in. A request that was not approved, or a
// link that ended, exits non-zero.
func finishTouch(
	cmd *cobra.Command,
	client *api.AuthedClient,
	backplaneURL, idArg string,
	out *touchOutcome,
	err error,
	opts decisionOpts,
) error {
	if err != nil {
		return routeTouchError(cmd, backplaneURL, err, opts.JSONOut)
	}
	if out.detail == nil {
		return nil // --no-wait: the link is printed.
	}
	detail := out.detail
	if out.notApproved == "" && opts.Wait && !viewWaitsForRequester(detail) && !runHasResult(detail) {
		var ended bool
		if detail, ended, err = waitForRun(cmd, client, detail.Id, nil, opts.JSONOut); err != nil {
			return routeRequestError(cmd, backplaneURL, err, opts.JSONOut)
		}
		if !opts.JSONOut && ended {
			fmt.Fprintln(cmd.OutOrStdout(), runEndedNoResultNote)
		}
	}
	if opts.JSONOut {
		if perr := output.PrintJSON(cmd.OutOrStdout(), detail); perr != nil {
			return perr
		}
	} else {
		printDecision(cmd.OutOrStdout(), idArg, detail, nil)
	}
	if out.notApproved != "" {
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected("MEHO did not approve: "+out.notApproved+"."), opts.JSONOut)
	}
	if !opts.JSONOut {
		if viewWaitsForRequester(detail) {
			fmt.Fprintln(cmd.OutOrStdout(), requesterFetchNote(idArg, detail))
		} else {
			printRunHint(cmd.OutOrStdout(), idArg, detail, false)
		}
	}
	return nil
}
