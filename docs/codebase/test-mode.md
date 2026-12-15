# Test mode (`YOLO_MODE`)

Test mode is the one switch for a test install. It is off by default and
holds for the whole install. With it on, one robot login approves waiting
requests in the web console, by the robot's own rules. MEHO gets no new
way to approve: no MCP tool, no REST route and no CLI command reads test
mode.

Never turn test mode on for an install that reaches real systems.

## Overview

- `YOLO_MODE=true` turns test mode on. It is an install variable, read at
  start. Nothing is stored: a change needs a restart.
- `YOLO_MODE_ROBOT_SUB` names the robot login: the `sub` of a person-like
  Keycloak user that a robot uses in the web console. With `YOLO_MODE` on
  and `YOLO_MODE_ROBOT_SUB` empty, MEHO refuses to start with a plain
  message.
- With test mode on, the robot login approves every waiting request in
  the web console with its session, also its own change of rights or of
  the policy: no fresh sign-in is asked from it for its own change. Its
  decisions are marked on the approval row. The approve of a policy edit
  that turns approval off or lowers a risk level asks the robot for a
  fresh sign-in like every person (`fresh_sign_in_missing`, the card's
  `needs_fresh_sign_in`; a card without it asks for the sign-in too). Every other login keeps every sign-in rule: a
  person who approves their own change of rights, or an edit that turns approval off or lowers a risk level, needs a
  fresh sign-in.
- The robot login keeps its role. A robot login with the Reader role is
  refused like any Reader. The approve rules (who may approve which risk
  level, the self-approval rule) hold as for a person.
- A direct console run of a dangerous setting (for example turning
  approval off) still asks the
  robot login for a fresh sign-in (`console_run_auth`). The robot can sign
  in again by itself for those. A REST or CLI approve of a change of
  rights keeps its answer.
- A delegated decision (an approve or reject whose reason ends with an
  `Instructed-by:` block) is allowed only while test mode is on.
- Test mode is the one switch for a test install. MEHO does not read the
  variables of the old sandbox mode (`MEHO_SANDBOX_MODE`,
  `MEHO_SANDBOX_MODE_CONFIRM`); the start writes a warning for each one
  that is still set. The audit column `audit_log.sandbox_mode` records
  whether test mode was on when the row was written. This holds for rows
  written since release 0.50. A row written by an older release keeps its
  value (whether the old sandbox mode was on), so it says nothing about
  test mode.

Where test mode shows:

| Surface | What it shows |
|---|---|
| Web console | A red banner on every page, also the pages that do not use `base.html` (session ended, tenant choice, tenant refused, broadcast wall): "Test mode is on. A robot login approves waiting requests on this install. Do not connect real systems." The element has `data-yolo-banner`. |
| `GET /api/v1/health` | `yolo_mode: "on"` or `"off"`, also for a login that chose no tenant yet. |
| `GET /ready` | `features.approval_queue.yolo_mode` (for a caller with metrics access). |
| `GET /version` | `YOLO_MODE` in `agent_switches`: it changes what an agent reads. |
| MCP | The server instructions start with one `<<TEST_MODE>>` … `<<END_TEST_MODE>>` block with the banner sentence. `meho_status` carries `yolo_mode: "on"`. With test mode off, nothing is added to either. |
| `meho status` | One warning line on stderr when the health answer says `"on"`. `meho status --json` prints `yolo_mode` only while it is `"on"`, so with test mode off its JSON is as before. |
| `meho login` | One warning line on stderr when `agent_switches.YOLO_MODE` of `GET /version` is true. Login reads `GET /version` anyway, and makes no signed-in health call for this. |
| Audit log | One `test_mode.on` row at each start with test mode on. |
| Log | One `test_mode_on` warning line at each start with test mode on. |

## Key types

All in `backend/src/meho_backplane/yolo_mode.py`:

- `yolo_mode_active()` and `yolo_mode_label()`: whether test mode is on,
  read from the settings.
- `yolo_banner_on()` and `set_yolo_banner_on()`: the banner flag of the
  console. The start step sets it once; it is off when nothing set it. The
  templates read only this flag, so drawing a page reads no settings.
- `is_test_mode_robot(operator)`: true only when test mode is on, the
  robot login is set, and the login's `sub` is exactly that value.
- `start_yolo_mode(settings)`: the start step (called from `main.py`,
  right after the check of the removed install variables,
  `check_removed_variables`). It refuses an empty robot login
  (`YoloModeConfigError`). With test mode on it writes the audit row and
  the warning line.
- `TEST_MODE_BANNER`, `TEST_MODE_ROBOT_RULE` (`test_mode:robot_approval`),
  `TEST_MODE_AUDIT_PATH` (`test_mode.on`).

In `backend/src/meho_backplane/auth/approval_sign_in.py`:

- `ApprovalAuth.test_mode_robot`: the proof of a robot decision.
- `test_mode_robot_auth(operator)`: builds that proof from the session's
  own sign-in (`channel: web`, `method: test_mode_robot_session`, the
  session's `auth_time`, `sid` and `acr`). The method says that the proof
  is the robot's existing session, not a fresh sign-in.

## Control flow

A console approve (`POST /ui/approvals/{id}/approve`):

1. The route calls `web_approval_auth`
   (`ui/routes/approvals/sign_in.py`). When `is_test_mode_robot` is true,
   it returns `test_mode_robot_auth(operator)`, for every request. For
   every other login it returns the proof of the session's own sign-in
   (`session_auth`).
2. `approve_request` (`operations/approval_queue.py`) checks the role,
   the approve rules and the request as for every approve.
3. For a robot proof (`_is_test_mode_robot_proof`: the proof is marked,
   and the login is still the robot with test mode on), no fresh sign-in
   is asked for the approve of the login's own change of rights
   (`fresh_sign_in_missing`). Any other proof keeps that check.
4. The `approval.decision` audit row carries `approval_auth` with
   `test_mode_robot: true` and `method: test_mode_robot_session`, and
   `rule: "test_mode:robot_approval"`. The `approval.approved` step event
   carries `test_mode_robot: true`.

The Approve button: `approve_sign_in_state` tells the console that the
robot login needs no fresh sign-in for its own change of rights, so the
button is active there. For an edit that turns approval off or lowers a risk level, the robot
login is asked like every person: with a session sign-in older than
`PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`, the button is the sign-in link.

A console reject (`POST /ui/approvals/{id}/reject`) needs no new sign-in
for anyone. A reject by the robot login passes `test_mode_robot_auth` to
`reject_request`, so its decision row carries the same `approval_auth`
and `rule`, and its `approval.rejected` step event carries
`test_mode_robot: true`. Another person's reject is recorded as before.
A reject row never counts as a use of a sign-in, also when it holds
`approval_auth` (`auth/sign_in_use.py`), so a robot reject does not use
up a sign-in that a later approve needs.

A REST or CLI approve builds its proof with
`approval_sign_in_auth`, which never marks a proof as a robot
proof. So test mode changes nothing on those paths. The guard test
`test_no_approve_path_outside_the_console_reads_test_mode` in
`backend/tests/cross/test_yolo_mode.py` fails when a REST route, an MCP tool or
a CLI command that approves names test mode.

A start:

1. `start_yolo_mode` runs after `check_removed_variables` in the app
   start.
2. Test mode off: nothing happens.
3. Test mode on: an empty `YOLO_MODE_ROBOT_SUB` refuses the start. Else one
   audit row is committed (`path: test_mode.on`,
   `operator_sub: system:test-mode`, class `security_event`, no tenant,
   payload `{yolo_mode, host, robot_sub}`; `host` is the host of the MCP
   resource URI), and one `test_mode_on` warning line is logged.

## Settings and chart

| Setting | Env var | Helm value | Default |
|---|---|---|---|
| `Settings.yolo_mode` | `YOLO_MODE` | `config.yoloMode.enabled` | `false` |
| `Settings.yolo_mode_robot_sub` | `YOLO_MODE_ROBOT_SUB` | `config.yoloMode.robotSub` | empty |

The chart renders both variables only when `config.yoloMode.enabled` is
true. The chart schema then requires a non-empty `robotSub`. Both are
install variables and never in the settings file (see
[settings.md](settings.md)).

## Dependencies

- The proof of a console approve: [approvals.md](approvals.md) and
  `ui/routes/approvals/sign_in.py`.
- The MCP server instructions: `mcp/server.py` (`_test_mode_band`).
- The CLI: `cli/internal/cmd/status.go` (`printTestModeWarning` for
  `meho status`, `printLoginChecks` for `meho login`, which reads
  `agent_switches` of `GET /version`).

## References

- Operator guide: docs-site "Approvals and break-glass", section "Test mode".
- Delegated decisions: [approvals.md](approvals.md), section "Delegated
  decisions are allowed only while test mode is on".
