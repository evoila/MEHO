# Watch your estate with sensors

Everything so far was interactive: you asked, MEHO answered. [Sensors](../reference/words.md#sensor)
make the backplane watch on its own. A **sensor** pins one tuple —
*[operation](../reference/words.md#operation) + params + assertion + cadence + severity* — that a
built-in runner evaluates on a schedule, entirely deterministically
(no LLM in the loop). **[Dashboards](../reference/words.md#dashboard)** compose sensors into a single
rolled-up state, and an optional agent **investigator** can triage a
dashboard the moment it goes red.

This guide registers a sensor on the Kubernetes [target](../reference/words.md#target) from the
previous guides, composes a dashboard, breaks something on purpose,
and reads the result.

!!! note "Prerequisites, roles, and maturity"

    - A probe-green target and the operation ladder from
      [Run your first operations](first-operations.md) — a sensor is
      just an operation call on a timer.
    - Creating sensors and dashboards requires **tenant_admin**; an
      operator-role JWT gets `403 insufficient_role`. Listing and
      reading need only operator.
    - Sensors are **beta** — see the
      [feature-maturity index](../reference/maturity.md) for what
      that promise means and the road to GA.

## The five states

Every sensor evaluation lands in exactly one of [five states](../reference/words.md#five-states) — the
same vocabulary everywhere (sensor projection, dashboard rollup, UI):

| State | Meaning |
|---|---|
| `ok` | Evaluated; assertion passed. |
| `degraded` | Evaluated; assertion failed at the *degraded* band. |
| `critical` | Evaluated; assertion failed at the *critical* band. |
| `unknown` | Could not be judged — the dispatch failed (most often credentials, see [the backend caveat](#sensors-and-your-credential-backend)), the value had the wrong type, or the sensor has gone stale (no evaluation past its due time plus a 60-second grace). |
| `skip` | Not scheduled — the sensor is paused. |

## Step 1 — pick a safe operation

A sensor may only pin an operation whose [`safety_level`](../reference/words.md#risk-level) is **`safe`**
— the runner auto-executes on a schedule with nobody watching, so
`caution`/`dangerous` ops are refused at create time (422
`sensor_requires_safe_operation`). Find the op exactly as in the
previous guide:

```bash
meho operation search k8s-1.x "list pods" --group workload
# -> k8s.pod.list   safety_level=safe   requires_approval=false
```

Our check: *no pod in the cluster should be off `Running` phase*. The
call we want the runner to repeat is the one you already ran by hand:
`k8s.pod.list` with `{"all_namespaces": true, "field_selector":
"status.phase!=Running"}` — a healthy estate returns `total: 0`.

### Pick the connector version that matches the target

A [connector](../reference/words.md#connector) can state the target versions its operations work on, for
example `vmware-rest-8.0` for vCenter 8.0.x and `vmware-rest-9.0` for
vCenter 9.0.x. MEHO checks the target's version each time the sensor
runs. When the version is outside the connector's range, MEHO does not
run the operation, and the sensor can read `unknown`. Its evidence has the
reason `dispatch_not_ok`, and the field `dispatch_error` holds
`unqualified_target_version`. To see the full error, run the operation
by hand:
`meho operation call <connector_id> <op_id> --target <name>`.

For an operation from an API file, MEHO first looks for the
same operation on the [connector version](../reference/words.md#connector-version) that matches the target, and
runs it there when it exists and is turned on.

So pin the connector whose version matches the target. To see the
target's version, run `meho targets describe <name>`. To move a sensor
to the right connector, change it with
`meho sensor edit <sensor_id> --connector-id <id>` (see
[Change a sensor or a dashboard](#change-a-sensor-or-a-dashboard)).

## Step 2 — create the sensor

The **assertion** is a bounded two-part spec: one `select` (a path
into the operation's result) feeding one typed comparator —
`threshold`, `equals`, `in`, `bool`, or `freshness`. It is
deliberately not a query language.

```bash
meho sensor create \
  --name pods-not-running \
  --connector-id k8s-1.x \
  --op-id k8s.pod.list \
  --target '{"name": "lab-rke2"}' \
  --params '{"all_namespaces": true, "field_selector": "status.phase!=Running"}' \
  --assertion '{"select": {"path": "$.total"},
                "compare": {"type": "threshold", "op": "gt", "degraded": 0, "critical": 2}}' \
  --cadence-kind interval --interval-seconds 60 \
  --severity critical --for-seconds 120
```

Reading the assertion: select the result's `$.total`; the state goes
non-green when `value <op> bound` is true — here `degraded` as soon as
any pod is off-phase (`> 0`), `critical` at three or more (`> 2`).
The more severe band wins.

### Count only the rows that match: every host is connected

A `count` can keep only the rows where one field has, or has not, a
given value. Add `where` to the `select`. This check counts the vCenter
hosts that are not connected:

```bash
meho sensor create \
  --name hosts-connected \
  --connector-id vmware-rest-9.0 \
  --op-id GET:/vcenter/host \
  --target '{"name": "<vcenter-target>"}' \
  --assertion '{"select": {"path": "$[*]", "aggregate": "count",
                           "where": {"field": "connection_state", "op": "ne", "value": "CONNECTED"}},
                "compare": {"type": "threshold", "op": "gt", "critical": 0}}' \
  --cadence-kind interval --interval-seconds 300
```

- The host list is a plain list of rows, so the path is `$[*]`. Each
  row has `name` and `connection_state` (`CONNECTED`,
  `DISCONNECTED`, `NOT_RESPONDING`).
- `op` is `eq` (keep the rows with the value) or `ne` (keep the rows
  without it). A row that has no such field counts as `null`.
- All hosts connected: the count is 0 and the check is `ok`. One host
  stops answering: the count is 1 and the check is `critical`.
- When the check fails, its result lists the matching rows (at most 5),
  so you see which hosts. The result also says how many rows it checked
  (`rows_checked`).
- `where` works only with `"aggregate": "count"`. Each selected row must
  be an object; otherwise the check is `unknown`.

The other knobs:

- `--cadence-kind interval --interval-seconds N` (5–86400) **or**
  `--cadence-kind cron --cron-expr "*/5 * * * *"` with an optional
  `--timezone` (IANA, default UTC). The runner ticks on a ~10-second
  grid, so very short intervals quantize to it.
- `--severity` (`degraded` | `critical`, default `critical`) is a
  **cap** on what this sensor can contribute to a dashboard — a
  `severity: degraded` sensor can never drive a dashboard critical.
- `--for-seconds` is hold-time hysteresis: a failing state only
  counts toward the rollup after it has held that long (recovery is
  immediate). Our `120` means a single flapping pod won't page
  anyone. With a hold time, the dashboard page shows the new state when
  the hold time ends. A mail, if the dashboard sends one (see Step 4),
  goes out with the next result of a check of that dashboard. For a
  dashboard of daily checks, that can be the next day. A hold time of 0
  sends the mail with the result itself.

Verify:

```bash
meho sensor list
# ID      NAME              CONNECTOR  TARGET       STATUS  LAST_STATE  CADENCE    NEXT_FIRE_AT          SEVERITY
# <uuid>  pods-not-running  k8s-1.x    k8s 1.31.4   active  ok          every 60s  2026-07-31T09:21:12Z  critical
```

`CONNECTOR` is the connector the sensor uses. `TARGET` is the target's
product and version, as the last probe found them (or as you set them).

### When the connector does not fit the target

Each connector works with a range of product versions. MEHO runs an
operation only on a target inside that range. So a sensor on the wrong
connector reads `unknown` at its next run. This happens most often after
an upgrade: a new probe finds a new version, and the sensor's connector
does not cover it.

MEHO checks this for you. The check uses the version from the target's
last probe, so it is always up to date:

- **`meho sensor list`** and the **Sensors** page (`/ui/sensors`) show a
  warning for each sensor whose connector does not fit its target. The
  warning names the connector that fits, when there is one:

    ```text
    warning: sensor vm-count: The target runs vmware 8.0.3. Connector
    vmware-rest-9.0 works only with versions >=9,<10. Connector
    vmware-rest-8.0 fits this target. The Sensor may read unknown until
    this is fixed.
    ```

- **`meho sensor create`** refuses a sensor whose connector does not fit
  its target, with 422 `sensor_connector_mismatch` and the same warning.
  Use the connector the warning names. If you want this sensor anyway,
  add `--force` (`force: true` in REST and [MCP](../reference/words.md#mcp)). The warning then stays
  in the list.

MEHO cannot check a sensor whose target has no known version yet. Probe
the target, or set its version, and the list shows the result.

### When the target has never answered

A target can have a failed probe and no call to it that ever worked. A
sensor on such a target may never get a good result. MEHO shows this in
two places:

- The **Targets** page (`/ui/connectors`) marks the target with
  "never answered", and the target's own page shows the warning "This
  target has never answered".
- **`meho sensor create`** refuses a sensor on such a target, with 422
  `sensor_target_never_answered`. Fix the target first, then probe it
  again. If you want the sensor anyway, add `--force` (`force: true` in
  REST and MCP). When the connector does not fit the target either, the
  one `sensor_connector_mismatch` refusal names both warnings.
- **`meho dashboard import`** refuses a file that puts a sensor on such a
  target, also with `--dry-run`. `--force` imports it anyway.

The warning goes away with the first good answer of the target: a probe
that works, or a call to it that works. After a re-probe that works, the
warning on the target's page goes away without a reload. A result that a
remote runner sent does not count. A target that only a remote runner can
reach keeps the warning. Create its sensors with `--force`.

To change a sensor later, use `meho sensor edit` (see
[Change a sensor or a dashboard](#change-a-sensor-or-a-dashboard)).
To stop a sensor for a while, pause it. A paused sensor is not run, so it
does not call its target. It keeps its id, its result history and its place
in every dashboard:

```bash
meho sensor pause <uuid>
meho sensor resume <uuid>
```

Pause and resume are safe to run twice. Use them, for example, while you fix
the credential of the target.

MEHO also pauses a sensor for you in two cases. The first is a stored
cadence that no longer parses (`status_reason` is `invalid_cadence:<error>`).
The second is a target that refuses the login several times in a row
(`status_reason` is `auth_failed:ConnectorAuthError`). By default this is 3
times; set `SENSOR_AUTH_FAILURE_PARK_THRESHOLD` to change it. This stops a
stale credential from being tried on every run. MEHO then mails a warning to
the mail recipients (`--notify-email`) of every dashboard that holds the
sensor. Fix the credential, then resume the sensor. A sensor that reads `critical` or `unknown` for other
reasons stays `active`. To remove a sensor and its history, delete it:

```bash
meho sensor delete <uuid>
```

## Step 3 — compose a dashboard

```bash
meho dashboard create --name estate-health \
  --description "Lab estate, rollup of the deterministic checks" \
  --sensor-id <uuid-from-sensor-list>
```

`--sensor-id` repeats for more members. To add or remove members later,
use `meho dashboard edit` (see
[Change a sensor or a dashboard](#change-a-sensor-or-a-dashboard)).
Read it back:

```bash
meho dashboard show <dashboard_id>
```

The dashboard's state is computed **on read**, worst-of its members,
with these rules:

- `skip` members are excluded from the fold; `unknown` members
  contribute as `degraded` — a sensor that cannot evaluate is a
  problem, not a pass.
- A dashboard created or edited with `--no-answer-state critical`
  counts a member as `critical` in two cases: its last confirmed result
  is `unknown` (after its hold time), or MEHO paused it after refused
  sign-ins (at once). A late member, a member that never ran, and a
  member a person paused count as before. The page shows the state
  each time it is read. The stored state and the mails change only when
  a member check posts a result (see `--for-seconds` above).
- Each member's contribution is capped at its `severity`.
- A failing state inside its `for:` window contributes `ok` and shows
  as *pending* in the member breakdown.
- Zero members rolls up `unknown`; all-`skip` rolls up `skip`.

The same view lives in the operator console at `/ui/checks` (list)
and `/ui/checks/{dashboard_id}` (member breakdown). Dashboards have
CLI, REST, and UI surfaces; sensors additionally have MCP tools
(`meho_sensor_list` / `meho_sensor_create` / `meho_sensor_delete` /
`meho_sensor_pause` / `meho_sensor_resume` / `meho_sensor_results`) —
**dashboards have no MCP
tools today**.

## Step 4 — break something and watch

Push one pod out of `Running` in the watched cluster — point a
deployment at a nonexistent image tag (it schedules, then sticks in
`ImagePullBackOff`), or kill a node if the lab is yours to break:

```bash
meho operation call k8s-1.x k8s.pod.list \
  --target lab-rke2 \
  --params '{"all_namespaces": true, "field_selector": "status.phase!=Running"}'
# -> total: 1
```

Then watch the timeline unfold:

1. Within the next interval the runner evaluates, the assertion
   selects `$.total = 1`, and `last_state` flips to `degraded`
   (`meho sensor list`); `state_since` records the flip.
2. For the first 120 seconds (`--for-seconds`), the dashboard still
   reads green and the member shows **pending** — that's the
   hysteresis absorbing flaps.
3. Once held past the window, `meho dashboard show` (and
   `/ui/checks`) goes `degraded`. Escalate the break to three
   off-phase pods and it crosses to `critical`.
4. Fix the deployment. Recovery is immediate on the next evaluation —
   no hold-time on the way back to `ok`.

The example dashboard changes only on the page. It sends no mail: it
has no recipient, and its mail floor is `critical` by default. To get a
mail at `degraded`, run
`meho dashboard edit <dashboard_id> --notify-email <address> --notify-min-state degraded`;
the server sends only to addresses its `MAIL_RECIPIENT_ALLOWLIST`
allows. Then the mail goes out with the next evaluation of a sensor of
that dashboard after the hold time, and an all-clear mail goes out when
the dashboard turns green.

Each evaluation stores its evidence on the sensor's projection
(`last_value`, `last_evidence`, `last_evaluated_at`) — enough to see
*what* the assertion saw last. MEHO also keeps each evaluation: see the
history with `meho sensor results <sensor_id>` (filters `--from`,
`--to`, `--state`). MEHO keeps this history for 7 days by default
(`CHECKS_EVIDENCE_RETENTION_DAYS`).

## Run a sensor once now

A new sensor waits one full interval for its first run. To see a result
sooner, or to check a sensor again between two scheduled runs, ask MEHO
to run it now:

```bash
meho sensor run <sensor_id>
meho sensor results <sensor_id>
```

MEHO does not run the check inside the command. It makes the sensor due
at once, and the runner runs it at its next tick (10 seconds by default),
with its normal login and rules. Read the new result with
`meho sensor results`. A paused sensor is refused: run
`meho sensor resume <sensor_id>` first. Sending the command twice is safe.
It needs the `tenant_admin` role.

## Change a sensor or a dashboard

You can change a sensor or a dashboard in place. Its id stays. A sensor
also keeps its result history and its place in every dashboard. Only the
flags you give change.

Change a sensor, for example to move it to another connector version:

```bash
meho sensor edit <sensor_id> --connector-id <new-connector-id>
```

You can change `--name`, `--connector-id`, `--op-id`, `--params`,
`--assertion`, the cadence and `--severity`. To switch from an interval
to a cron cadence, give the kind and its field together:

```bash
meho sensor edit <sensor_id> --cadence-kind cron --cron-expr "*/5 * * * *"
```

MEHO checks the changed sensor like a new one: the operation must exist
and be `safe`. The sensor runs once right after the change, so you see
the new result on the next runner tick.

Change a dashboard: add or remove members, change the name or the mail
settings:

```bash
meho dashboard edit <dashboard_id> \
  --add-sensor <uuid> --remove-sensor <uuid> \
  --notify-min-state degraded
```

`--add-sensor` and `--remove-sensor` repeat. `--notify-email` sets new
recipients; `--notify-off` turns mail off. Sending the same edit twice
changes nothing the second time.

Both edits need the `tenant_admin` role. The audit log records the old
and the new value of each changed field. The REST routes are
`PATCH /api/v1/sensors/{id}` and `PATCH /api/v1/checks/dashboards/{id}`.

## Acknowledge a finding

Sometimes a red sensor is known and someone is on it. You can
acknowledge it for a set time, with a reason. The sensor keeps running
and its real state stays visible.

```bash
meho sensor ack <sensor_id> --until 72h \
  --reason fix_planned --note "Disk swap on Friday"
```

- `--until` is required: a time (`2026-12-01T18:00:00Z`) or a duration
  from now (`72h`). At most 90 days.
- `--reason` is `accepted_risk`, `fix_planned` or `false_alarm`.
- `--note` is a short text that says why.

While the acknowledgement is active:

- the advisory on operation answers says "acknowledged" instead of the
  warning;
- the warning mails for this sensor are not sent again (the all-clear
  mail still goes out);
- the dashboard page shows who acknowledged it, until when and why,
  next to the real state.

It ends at the end time. It ends earlier when the sensor gets worse,
for example from `degraded` to `critical`. Then the warnings come back:
the advisory warns again, and when the sensor still fails at the end
time, the dashboard's recipients get a mail that says the
acknowledgement ended, if the sensor's state reaches the dashboard's
mail floor (`--notify-min-state`). MEHO writes an [audit row](../reference/words.md#audit-record) when you acknowledge,
and when it ends.

You need the `operator` role or higher, or the approver right (a person
who may approve requests can acknowledge too, even with the `read_only`
role). An agent cannot acknowledge, and there is no MCP tool for it. The REST route is
`POST /api/v1/sensors/{id}/acknowledgement`. A green sensor is refused,
and so is a sensor that is already acknowledged.

## Copy a dashboard to another site

Write a dashboard and its sensors to one file:

```bash
meho dashboard export <name> --output health-check.json
```

The file holds the operation, params, rule, cadence and severity of each
sensor. It holds no ids, no state and no mail address. Each target name
in it is a placeholder.

At the other site, map each placeholder to a target there, and look
first with `--dry-run`:

```bash
meho dashboard import health-check.json \
  --map-target <placeholder>=<target> --dry-run
meho dashboard import health-check.json \
  --map-target <placeholder>=<target>
```

- MEHO checks the whole file first. When a placeholder is not mapped, a
  target is not found, an operation is unknown or not `safe`, or a
  connector does not fit its target, it changes nothing and lists every
  problem. `--force` imports a sensor whose connector does not fit.
- Sensors and the dashboard are matched by name. A missing one is
  created, a different one is updated, an equal one stays. Importing the
  same file twice changes nothing the second time.
- The dashboard's members become the sensors of the file. A member that
  is not in the file leaves the dashboard, but MEHO does not delete it.
  The mail address of the dashboard stays as it is.

Export needs the `operator` role, import `tenant_admin`. Each import
writes an audit row. The REST routes are
`GET /api/v1/checks/dashboard-files/export?name=<name>` and
`POST /api/v1/checks/dashboard-files/import`.

## Watch an Azure subscription (budget, policy, Advisor)

Three sensors and one dashboard for one Azure subscription. The file below
is a dashboard file, so you import it in one step.

What each sensor measures:

| Sensor | Value | Degraded | Critical | Checked |
|---|---|---|---|---|
| `<dashboard>-budget-used` | Highest percent used of the budgets, in the current budget period | 80 or more | 100 or more | every day |
| `<dashboard>-policy-non-compliant` | Non-compliant resources now | above the baseline | more than 10 above the baseline | every 6 hours |
| `<dashboard>-advisor-high-impact` | Open high-impact Advisor recommendations now | above the baseline | more than 10 above the baseline | every day |

The baseline is the count on the day you make the sensor. Read it once:

```bash
meho operation call azure-arm-2026.10 azure.policy.compliance.summary \
  --target <azure-target>
meho operation call azure-arm-2026.10 azure.advisor.recommendation.list \
  --target <azure-target> --params '{"impact": "High"}'
```

Put the `non_compliant_resources` number and the Advisor `count` into the
file as the `degraded` bounds (`12` and `3` below), and add 10 for the
`critical` bounds (`22` and `13`). Save the file, then import it:

```json
{
  "format": "meho-dashboard/1",
  "dashboard": {
    "name": "azure-subscription-health",
    "description": "One Azure subscription: budget used in the current period, non-compliant resources and high-impact Advisor recommendations against their baseline.",
    "notify_min_state": "critical"
  },
  "sensors": [
    {
      "name": "azure-subscription-health-budget-used",
      "connector_id": "azure-arm-2026.10",
      "op_id": "azure.cost.budget.list",
      "target": "azure-subscription",
      "params": {},
      "assertion": {
        "select": {
          "path": "$.budgets[*].percent_used",
          "aggregate": "max"
        },
        "compare": {
          "type": "threshold",
          "op": "gte",
          "degraded": 80,
          "critical": 100
        }
      },
      "cadence_kind": "interval",
      "interval_seconds": 86400,
      "severity": "critical"
    },
    {
      "name": "azure-subscription-health-policy-non-compliant",
      "connector_id": "azure-arm-2026.10",
      "op_id": "azure.policy.compliance.summary",
      "target": "azure-subscription",
      "params": {},
      "assertion": {
        "select": {
          "path": "$.non_compliant_resources"
        },
        "compare": {
          "type": "threshold",
          "op": "gt",
          "degraded": 12,
          "critical": 22
        }
      },
      "cadence_kind": "interval",
      "interval_seconds": 21600,
      "severity": "critical"
    },
    {
      "name": "azure-subscription-health-advisor-high-impact",
      "connector_id": "azure-arm-2026.10",
      "op_id": "azure.advisor.recommendation.list",
      "target": "azure-subscription",
      "params": {
        "impact": "High"
      },
      "assertion": {
        "select": {
          "path": "$.count"
        },
        "compare": {
          "type": "threshold",
          "op": "gt",
          "degraded": 3,
          "critical": 13
        }
      },
      "cadence_kind": "interval",
      "interval_seconds": 86400,
      "severity": "critical"
    }
  ]
}
```

```bash
meho dashboard import azure-health.json \
  --map-target azure-subscription=<azure-target> --dry-run
meho dashboard import azure-health.json \
  --map-target azure-subscription=<azure-target>
```

Import finds a sensor by its name. So each sensor name starts with the
dashboard name. To watch a second subscription, change the dashboard name
in a copy of the file (for example `azure-sub-b-health`) and change the start
of the three sensor names the same way. Otherwise the second import changes
the sensors of the first subscription.

A budget with no amount has no percent, and a sensor with no value shows
`unknown`, never `ok`. The Python version of these recipes is
`meho_backplane.connectors.azure.sensor_templates`.

## The investigator (optional deep tier)

When a dashboard's rollup crosses from green into a non-green state,
MEHO can fire a **diagnose-only** agent investigation: affected
sensors are correlated through the topology graph so one underlying
cause produces exactly one investigation, known-noise verdicts are
suppressed, and the agent writes a structured finding — verdict,
evidence, recommended action — into [tenant](../reference/words.md#tenant) [memory](../reference/words.md#memory)
(`checks-noise-<group-key>`), retrievable via `search_memory`.

It is off until you opt in, and it has real prerequisites:

- An **enabled agent definition named `checks-investigator`** in your
  tenant (the name is configurable deploy-side). The
  [checks investigator example](https://github.com/evoila/meho/tree/main/examples/checks-investigator)
  shows it: a read-only toolset, and an agent login registered with
  `--grants read-everything`. With the default policy, its writes wait for [approval](../reference/words.md#approval).
- The agent runtime, which is **experimental** maturity — check the
  [feature-maturity index](../reference/maturity.md) before leaning
  on it.
- Topology anchors for your targets (correlation degrades to
  per-sensor findings without them).

The investigator never executes a change: any write op its agent
attempts parks in the approval queue like everyone else's.

**Next: start an agent.** A Sensor or a Dashboard can also start an agent when
it changes state, for example to find the cause. See
[Start an agent when a Sensor or Dashboard changes](scheduler.md#start-an-agent-when-a-sensor-or-dashboard-changes).

## Going further

The quickstart above is the core loop. A few surfaces extend it:

- **Threshold bands.** The assertion's `degraded` and `critical` bounds
  (Step 2) let one sensor carry two severities from a single evaluation
  — a soft warning and a hard alarm.
- **Notifications on transition.** A dashboard with recipients
  (`--notify-email`) mails them when its state changes and the old or
  the new state reaches its mail floor (`--notify-min-state`, `critical`
  by default). So a red estate reaches a person, and so does its
  all-clear, without anyone watching the console.
- **Which items breached.** When a sensor fails on an aggregate (a count
  over a threshold), its evidence carries a bounded **sample** of the
  offending rows — the specific objects or series that broke the check —
  so a notification or an investigation names *what* breached, not just
  *that* something did. A healthy tick's evidence is unchanged.
- **Where a change shows.** A dashboard change is shown in the console
  and the checks API, and it can send a mail (see notifications above).
  It is not posted to the activity feed. The feed carries notes that
  agents and people post.
- **The investigator.** The diagnose-only agent above turns a red
  dashboard into a structured, retrievable finding — read-only by
  design.

## Sensors and your credential backend

The honest operational caveat: scheduled evaluations run in the
background, with **no operator logged in** — so a sensor whose target
needs credentials depends on your deploy having a *background
credential identity*. Whether that exists depends on the credential
backend:

| Deploy | Target-bound sensors | What to do |
|---|---|---|
| Vault (default), no `checkRunner.*` configured | Evaluate **`unknown` forever** — the runner presents no identity Vault will honour. | Configure the check-runner service principal (`checkRunner.*` chart block) — but read the warning below first. |
| GSM, platform identity (no per-operator WIF) | Work — reads run under MEHO's own service account. | Nothing. |
| GSM, per-operator WIF, on GKE with pod identity | Work — background reads fall back to the pod's identity. | Nothing. |
| GSM, per-operator WIF, on-prem (no pod identity) | Evaluate **`unknown` forever** without the runner principal. | Configure `checkRunner.*`. |

Sensors on operations that read **no target credential** evaluate
fine on every backend, with zero extra configuration.

!!! warning "`checkRunner.*` on a Vault deploy widens background reads"

    The check-runner principal is not a GSM-only knob. On a Vault
    deploy it gives *all* background dispatch a token the documented
    default Vault role will accept — which can read every target
    credential in the policy's subtree. So on a Vault deploy the check
    runner does not start until `VAULT_CHECK_RUNNER_ROLE` names a Vault
    role of its own (not `VAULT_OIDC_ROLE`). Each read it makes must also
    stay inside the sensor's tenant path. Set up the role before
    enabling it:
    [`docs/deploying.md`](https://github.com/evoila/meho/blob/main/docs/deploying.md)
    and
    [`docs/cross-repo/vault-provisioning.md` § Bounding the check-runner principal](https://github.com/evoila/meho/blob/main/docs/cross-repo/vault-provisioning.md).

For the agent-run side of long unattended operation, see
[Durable credentials](scheduler.md#durable-credentials-surviving-unattended)
in the scheduler guide.

## What can go wrong here

| Symptom | What it means | Fix |
|---|---|---|
| 422 `sensor_requires_safe_operation` | The pinned op is `caution`/`dangerous`. Sensors auto-execute unattended, so only `safe` ops qualify — by design. | Pick a read-class op; check `safety_level` on the search hit. |
| 422 `sensor_operation_not_found` | `(connector_id, op_id)` resolves to nothing — usually a bare product name as `connector_id`. | Use the `<impl_id>-<version>` form (`k8s-1.x`), and an [`op_id`](../reference/words.md#op_id) from `meho operation search`. |
| 409 `sensor_name_conflict` | Sensor names are unique per tenant. | Rename or delete the old one. |
| 422 `sensor_connector_mismatch`, or a warning in `meho sensor list` | The connector does not work with the target's product or version. The sensor would read `unknown`. | Use the connector the warning names. See [When the connector does not fit the target](#when-the-connector-does-not-fit-the-target). |
| 422 `sensor_target_never_answered` | The target's last probe failed, and no call to it has worked yet. | Fix the address or the login of the target and probe it again. See [When the target has never answered](#when-the-target-has-never-answered). |
| A plain 422 validation error *before* any of the codes above | Schema validation runs first: the comparator `type` must be one of `threshold` / `equals` / `in` / `bool` / `freshness` (not `gt`/`lt` — those are the threshold's `op`), the cadence must be exactly one of interval (5–86400 s) XOR cron, the assertion is capped at 8 KiB, and a `status` field in the body is rejected. | Fix the spec shape; the error names the field. |
| Sensor stuck `unknown`, evidence says *"selection is not a scalar, found array"* | Your `select.path` points at a list (e.g. `$.rows`), not a scalar. | Select a scalar — `$.total` for list-shaped Kubernetes results — or add an `aggregate` (`count`, `max`, …) to the select. |
| Target-bound sensor `unknown` forever, dispatch error names a credential read | No background credential identity on this deploy — the table above. | Work [Sensors and your credential backend](#sensors-and-your-credential-backend). |
| No sensor is evaluated; the backplane log shows `sensor_runner_refused` | `checkRunner.*` is on, Vault is in use, and `VAULT_CHECK_RUNNER_ROLE` is unset or the same as `VAULT_OIDC_ROLE`. | Give the runner a Vault role of its own and set `VAULT_CHECK_RUNNER_ROLE` (see the warning above), or turn `checkRunner.enabled` off. |
| Sensor `unknown` though it was green a minute ago | Staleness: no fresh evaluation past `next_fire_at` + 60 s grace — the runner is down, or the previous evaluation is still in flight, so the sensor stays due until it ends. | Check the runner's health. A *parked* sensor is a different symptom: it shows `paused` and rolls up `skip`, never `unknown`. |
| Dashboard `unknown` with all members green | The dashboard has zero members — an empty member set rolls up `unknown` by rule. | Add members: `meho dashboard edit <dashboard_id> --add-sensor <uuid>`. |
| A sensor reads `unknown` with the reason `op_not_safe_at_dispatch` | The pinned operation is not `safe` now. For example, a connector re-ingest changed its safety class (the ingest result names the affected sensors in `safety_changes`), or the operation connects to an address you give (`pfsense.diag.ping` since v0.45.0). Sensors never run an operation that is not `safe`. | Pin a safe operation instead. For a ping, use `net.ping`. |
| A sensor reads `unknown`, reason `dispatch_not_ok`, and you need the full error | The check result keeps the error code and the error class, not the error text. | Run the operation by hand: `meho operation call <connector_id> <op_id> --target <name>`. |
| A sensor reads `unknown`, reason `dispatch_not_ok`, and `dispatch_error` is `unqualified_target_version` | The target's version is outside the version range of the sensor's connector, for example `vmware-rest-9.0` on a vCenter 8.0.3 target, or MEHO does not know the target's version yet. | Run the operation by hand to see the full error. Then delete the sensor and create it again on the connector that matches the target's version (`vmware-rest-8.0` for vCenter 8.0.x). For a target with no known version, run `meho targets probe <name>` or set its version. See [Pick the connector version that matches the target](#pick-the-connector-version-that-matches-the-target). |

**Where next:** compose sensors with the approvals workflow (a red
dashboard, an investigator finding, a gated remediation) — the
[approvals & break-glass guide](approvals-and-break-glass.md)
covers the gated half.
