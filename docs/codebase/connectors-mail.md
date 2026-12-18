# Mail connector (`connectors/mail`)

## Overview

The `mail.*` connector gives the backplane an **outward delivery
channel**: one typed op, `mail.send`, that delivers a plain-text email
through a deployment-level SMTP block. It is a **synthetic** connector
on the `net.*` mould (#2717, Initiative #2716) — no vendor connector
backs it, there is no `Connector` subclass, and the package calls
neither `register_connector` nor `register_connector_v2`. The handler is
a module-level function the dispatcher routes to with
`connector_instance=None` / `target=None`; recipients are **params**,
not a registered `Target`.

The op is registered under the natural key
`(product="mail", version="1.x", impl_id="mail-smtp")`, so the wire
`connector_id` is `mail-smtp-1.x`, which round-trips through
`parse_connector_id` back to `("mail", "1.x", "mail-smtp")`.

Two consumers share one implementation:

- **Dispatch** — agents and operators reach `mail.send` through the
  normal `call_operation` path (policy + audit + broadcast).
- **Direct import** — the checks notifier (#2719,
  `meho_backplane.checks.notify`) imports `transport.send_email()` and
  calls it in-process on every claimed Dashboard rollup transition that
  crosses the Dashboard's configured floor. See
  `docs/codebase/checks-notifications.md`.

Both run the identical recipient-allowlist floor and return-failures
contract, because both are the same function. An empty
`MAIL_RECIPIENT_ALLOWLIST` therefore makes Dashboard notification inert
too, not just agent-initiated sends.

## Key types

- `transport.MailSendResult` — frozen dataclass `{sent: bool,
  reason: str | None}`; `sent=True` ⇔ `reason is None`.
- `transport.send_email(*, to, subject, body)` — the single shared
  async transport. Screens every recipient, refuses when unconfigured,
  builds the `email.message.EmailMessage`, runs the blocking
  `smtplib` session via `asyncio.to_thread` (the socket is bound to
  the thread that opened it, so the whole session lives in one
  `to_thread` hop).
- `allowlist.assert_recipient_allowed(address)` /
  `parse_recipient_allowlist()` — the recipient floor.
- `ops.mail_send(operator, target, params)` — the dispatch handler; a
  thin adapter returning the audit-visible payload.
- `ops.register_mail_typed_operations` — the registrar, queued by the
  package `__init__` via `register_typed_op_registrar`.

## Control flow

`mail.send(to, subject, body)`:

1. every recipient is screened by `assert_recipient_allowed` **before
   any SMTP connection opens** — all-or-nothing (one refused recipient
   refuses the whole send, keeping the audit answer exact);
2. an empty `MAIL_SMTP_HOST` or `MAIL_FROM` refuses with
   `reason="smtp_unconfigured"`;
3. the `EmailMessage` is built (plain text only) and the blocking SMTP
   session runs on a worker thread: connect → `ehlo` → (`starttls` +
   re-`ehlo` when enabled) → (`login` when a username is configured) →
   `send_message` with an explicit envelope → `quit`;
4. the handler returns `{sent, reason, to, subject}` — the durable
   audit row's `raw_payload` records **who was mailed about what** and
   never the message body.

**TLS shape (RFC 8314):** port 465 selects implicit TLS
(`smtplib.SMTP_SSL` — TLS from the first byte, `starttls` moot); any
other port opens plaintext and upgrades via `starttls()` + re-`ehlo()`
when `MAIL_SMTP_STARTTLS` is set (default true).

**TLS trust (F08 / #270):** both TLS paths are handed an explicit
validating context (`ssl.create_default_context` — `check_hostname=True`,
`CERT_REQUIRED`), never smtplib's `context=None` fallback (which uses
`ssl._create_stdlib_context` with verification and hostname checking
**off**, so mail and credentials would flow to an unverified peer).
`MAIL_SMTP_CA_BUNDLE` optionally pins an internal relay's CA (a PEM path;
the bundle **replaces** the public roots, matching the target-level
`tls_ca_pin` posture). There is no verification-disable knob — trust an
internal relay by pointing `MAIL_SMTP_CA_BUNDLE` at its CA, never by
turning verification off. A wrong-name / untrusted-chain / expired
certificate is refused as `reason="smtp_tls_error"` before any AUTH or
message data reaches the peer.

**Credentials never ride a cleartext socket.** `_send_sync` carries an
`encrypted` flag — true from construction under implicit TLS, true
again once `starttls()` returns — and `login()` is gated on it.
`smtplib.login()` imposes no TLS precondition of its own, so
`MAIL_SMTP_STARTTLS=false` on a non-465 port with `MAIL_SMTP_USERNAME`
set would otherwise put base64-wrapped (not encrypted) credentials on
the wire. That combination is refused with
`reason="smtp_auth_requires_tls"` instead — the same posture as
Prometheus Alertmanager's `require_tls`, which defaults to true. The
flag is checked at the `login()` call site rather than pre-computed
from `starttls`/`port`, so a future change to how TLS is established
cannot leave the guard behind.

**Return-failures contract** (mould parity with `net.*`): a refused,
unconfigured, or delivery-failed send is the **product**, not an error
— dispatch `status="ok"` with `sent=false` and a stable reason code:

| reason | trigger |
|---|---|
| `not_in_recipient_allowlist` | a recipient failed the floor (incl. empty allowlist / unparseable address / a local part outside letters, digits and `. _ + -`) |
| `smtp_unconfigured` | `MAIL_SMTP_HOST` or `MAIL_FROM` unset |
| `smtp_connect_error` | `SMTPConnectError` or socket-level `OSError` (refused / DNS / timeout) |
| `smtp_auth_requires_tls` | a username is configured but the channel is still cleartext |
| `smtp_auth_error` | `SMTPAuthenticationError` |
| `smtp_recipients_refused` | `SMTPRecipientsRefused` (server rejected every recipient) |
| `smtp_tls_error` | `ssl.SSLError` on either TLS path (wrong name / untrusted chain / expired cert) |
| `smtp_error` | any other `SMTPException` |

The `except` ordering in `transport._send_sync` is load-bearing:
`SMTPException` subclasses `OSError` (since Python 3.4), so the SMTP
arms must precede the socket-level `OSError` arm.

## Configuration

One deployment-level SMTP block (no per-tenant config, #2717 scope),
all in `Settings` (`settings.py`, env-mapped in `get_settings`):

| env var | default | meaning |
|---|---|---|
| `MAIL_SMTP_HOST` | `""` | MTA host; empty ⇒ transport unconfigured |
| `MAIL_SMTP_PORT` | `587` | 465 ⇒ implicit TLS (`SMTP_SSL`) |
| `MAIL_SMTP_STARTTLS` | `true` | upgrade via STARTTLS on non-465 ports; off + a username ⇒ `smtp_auth_requires_tls` |
| `MAIL_SMTP_CA_BUNDLE` | `""` | PEM CA-bundle path pinning an internal relay's CA (replaces the system roots); empty ⇒ system trust. No disable-verification knob |
| `MAIL_SMTP_USERNAME` | `""` | `login()` runs only when set, and only on an encrypted channel |
| `MAIL_SMTP_PASSWORD` | `""` | `repr=False`; never logged |
| `MAIL_FROM` | `""` | From header + envelope sender; empty ⇒ unconfigured |
| `MAIL_RECIPIENT_ALLOWLIST` | `""` | the hard floor; empty ⇒ inert |

**Allowlist semantics** (inverted default, like
`MEHO_NETDIAG_PROBE_ALLOWLIST`): comma-separated full addresses
(`oncall@example.com`) and/or domains (`example.com`, leading `@`
accepted) naming the **entire** permitted recipient space. Matching is
case-insensitive on the whole address; a domain entry does **not**
match subdomains. An address the parser cannot positively read as
`local@domain` is refused — which also keeps a line break (CR/LF in a
recipient) out of the envelope.

**Plain local part.** A recipient's local part (the part before the
`@`) may hold only letters, digits and `. _ + -`. Any other character
(`%`, `!`, `<`, `>`, `=`, quotes, ...) refuses the recipient in
`allowlist._normalise_recipient`, so the rule holds for the instance
floor, the per-tenant list and every caller of `send_email`, including
the checks notifier. `mail.send`'s parameter schema applies the same
rule one layer earlier (`ops._PLAIN_RECIPIENT_PATTERN`), so a
dispatched call gets `invalid_params`. The string the floor checks and
the string the relay receives in `RCPT TO` are therefore the same plain
address. Set the relay to the same rule: on Postfix, `allow_percent_hack
= no` and `swap_bangpath = no` make the relay refuse `%` and `!` in a
local part too. A listed **full address** must itself be a plain
address, or it can never match.

A *subject* carrying a line break is rejected one layer earlier, by
`mail.send`'s parameter schema (`ops._SINGLE_LINE_PATTERN`), so the
dispatch returns the structured validation error (`status="error"`,
`extras["error_code"] == "invalid_params"`). The pattern excludes every
character `str.splitlines()` treats as a boundary — not just CR/LF, but
also VT, FF, the information separators, NEL, and U+2028/U+2029 —
because that is exactly the set `EmailMessage` refuses
(`len(value.splitlines()) > 1`). Rejecting it at the schema keeps the
return-failures contract intact: were the value to reach header
assignment it would raise `ValueError` and surface as a
`connector_error`. The screen is the schema, so it covers every
dispatched call but not the direct-import path — an in-process caller
such as the #2719 notifier is responsible for composing a single-line
subject. The checks notifier does exactly that: it folds every control
character out of the operator-authored Dashboard name before building
its subject (`checks/notify.py::_single_line`, see
`docs/codebase/checks-notifications.md`).

Malformed allowlist entries raise loudly at parse time rather than
being silently kept: whitespace, more than one `@`, an empty local part
or domain part (`foo@`, `@`), or a domain that folds away to nothing
(`...`). A bare `@` is the case worth naming — it used to parse to
`domains={""}`, matching no address while making the allowlist look
non-empty, so a typo that had disabled every send reported as an
ordinary "not listed" refusal instead of the "connector is inert"
diagnostic.

## Per-tenant recipient allowlist (#3499)

`MAIL_RECIPIENT_ALLOWLIST` is deployment-level (one MTA, one floor). On a
**shared** instance, MEHO also keeps a **per-tenant narrowing** override on
top of the instance floor. With it, an operator can limit the recipients of
one tenant, or turn its dispatched mail off, without changing other tenants.

**Where it lives.** `tenant.mail_recipient_allowlist` (nullable `Text`,
migration `0101`) resolved per dispatch by
`connectors/mail/tenant_policy.py::resolve_tenant_recipient_allowlist` (one
primary-key read per send, never cached, so a policy change governs the next
send in every process). Tri-state on the value:

| column | meaning |
|---|---|
| `NULL` (default) | **inherit** — no per-tenant screen; the instance floor alone governs |
| `""` (empty) | **deny** — the tenant's parsed allowlist is empty, so every dispatched `mail.send` for the tenant is refused |
| `"a@b.com,example.com"` | the tenant's own recipient space, still intersected with the instance floor |

**Where it is evaluated.** In the **dispatch handler** `ops.mail_send`, *before*
`transport.send_email`. Each recipient is screened against the tenant's parsed
set with the shared `allowlist.recipient_allowed` matcher; one refused recipient
returns `{sent: false, reason: "not_in_recipient_allowlist"}` (the same product
the instance floor uses, so the dispatch stays `status="ok"` and the denial is
audited synchronously through the normal path). The transport then applies the
instance floor as always — so the tenant screen can only **narrow**, never widen
past the deployment floor.

**Dispatch-only.** The screen is on the `call_operation` / CLI dispatch path,
which carries an `operator` (hence a `tenant_id`). The checks notifier's
direct-import `transport.send_email` call (#2719) is **not** tenant-dispatched —
it has no operator — so it keeps only the instance floor, unchanged. This is
deliberate: the notifier is a deployment-internal alert path, not an
agent/operator-initiated send that a tenant boundary should narrow.

**Fail-closed.** Unlike the flight-recorder resolver (fail-open, "capture less
on doubt"), this resolver fails **closed** — a DB read/parse error resolves to
deny (empty allowlist), never to inherit. Falling through to the instance floor
on a read error would defeat the containment the override exists to provide;
this is a delivery-authorization decision, so doubt reduces exposure. The deny
holds for that one send only, so a transient error does not pin the tenant.

**Operator surface.** Set/clear the override through
`PATCH /api/v1/tenants/mail-recipient-policy` (tenant_admin, a person only) or
`meho tenants mail-recipient-policy set --allowlist … | --clear`. The
instance settings file can set it too
(`spec.tenants[].policies.mail_recipient_allowlist`, see
[`settings.md`](settings.md)). Full write-path
detail: [`tenant-mail-policy.md`](tenant-mail-policy.md).

## Safety posture

`safety_level="caution"` + `requires_approval=False`: human/service
principals default-allow (operators and the checks notifier auto-run),
while agent principals land on the policy gate's `caution` ⇒
needs-approval default — and the ceiling keeps a permission row from
loosening past needs-approval (`auth/permissions.py`). The recipient
allowlist is the hard floor on every path either way.

`classify_op("mail.send")` falls through to `other` (full-detail
broadcast) — the broadcast payload carries recipients + subject, which
are audit-visible by design.

## Dependencies

Stdlib only: `smtplib` + `email.message.EmailMessage` +
`asyncio.to_thread` (no `aiosmtplib`; blocking SMTP on a worker thread
is fine at alert-mail volume). Structured logging via `structlog` —
events carry host/port/reason only, never the password or body.

## Known issues

- The SMTP session timeout is a module constant
  (`transport._SMTP_TIMEOUT_SECONDS`, 30 s), not a settings knob — no
  consumer has asked to tune it (#1177 substrate minimalism).
- No HTML, attachments, templating, or per-tenant **SMTP block** —
  explicitly out of scope for #2717; further transports
  (Slack/PagerDuty/webhook) are new connectors when a consumer asks. (A
  per-tenant **recipient allowlist** did ship in #3499 — see the section
  above; that narrows *who* a tenant may mail, not *which MTA* it uses.)

## References

- `backend/src/meho_backplane/connectors/mail/` — package
  (`transport.py`, `allowlist.py`, `ops.py`).
- `backend/tests/test_connectors_mail.py` — contract coverage.
- `backend/tests/test_api_v1_tenants_mail_recipient.py` — the per-tenant
  recipient policy route.
- Mould: `backend/src/meho_backplane/connectors/net/` +
  [`connectors-net-diagnostics.md`](connectors-net-diagnostics.md).
- Task #2717; Initiative #2716 (checks alerting delivery); notifier
  consumer #2719.
- Python 3.14 `smtplib`:
  <https://docs.python.org/3.14/library/smtplib.html>; RFC 8314
  (implicit TLS on 465); RFC 3207 (STARTTLS re-EHLO).
