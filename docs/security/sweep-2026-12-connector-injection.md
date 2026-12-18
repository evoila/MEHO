# Sweep: connector command, PowerShell, SQL and path injection (December 2026)

This sweep checked every connector module in this repository that builds a
shell command, a PowerShell script, a SQL or other query, a URL path, or a
program's argument list from values a caller or a vendor controls. It covers
the modules that were in `backend/src/meho_backplane/` on 17 December 2026.
Connectors that live in the private connector pack were not in this sweep.

## How it was done

- **Who could attack:** a low-rights caller or a hostile AI agent (attacker 2
  in [`.oss-scanner/threat_model.md`](../../.oss-scanner/threat_model.md)),
  and a hostile vendor API or host whose answers MEHO uses again (attacker 3).
- **Seven slices**, one auditor each: Linux shell over SSH; other shell and
  program arguments (bind9, rke2, freeipa, inventory, net, hetzner_robot,
  Kubernetes exec and kubeconfig); pfSense; PowerShell; SQL and query
  languages; URL paths in the shared call path and in Keycloak, Vault, Entra
  and Azure; URL paths in the other HTTP connectors.
- **The rule for a finding:** a finding counts only when it has a pytest
  reproducer that fails on an assertion. It must also pass
  `python .oss-scanner/hunt.py verify` (no network, and each run must fail).
  Guesses, style points and hardening ideas without a concrete attack are
  left out, or listed under "Checked, not a finding".
- **Two providers:** this sweep was run with Claude. A reviewer from a second
  AI provider checks the fixes and this report on the pull request.

## Results

| | Count |
|---|---|
| Slices | 7 |
| Findings with a failing reproducer | 8 (all verified with `hunt.py`, none rejected) |
| Fixed in the same pull request as this report | 5 (below) |
| Reported privately, fixed in a follow-up | 3 (one root cause, see "Open") |

### Fixed

| What | Where | Risk | Fix | Test |
|---|---|---|---|---|
| A path value of `.` dropped a part of the path. The HTTP client removes `.` parts, so `DELETE /users/{id}/sessions` with `id="."` went out as `DELETE /users/sessions`: a different endpoint than the policy check, the approver and the audit row saw. This affects every operation made from an API file (OpenAPI). | `operations/_rfc6570.py` (`has_dot_segment`), `operations/_branches.py` | high | `.` is refused like `..` (also as `%2e`). | `test_operations_branches_substitute_path.py`, `test_fuzz_path_substitution.py` |
| A `/` in a Kubernetes name reached a sub-part of an object. `k8s.cr.info` (a safe read with no approval) with `name="node-a/proxy/configz"` sent `/api/v1/nodes/node-a%2Fproxy%2Fconfigz`. The API server decodes `%2F` before it routes, so the call reached the node proxy, which otherwise waits for a person each time. | `connectors/kubernetes/_path_parts.py`, called from `_wire_span.py` | high | Every Kubernetes API request (all typed ops, not only `k8s.cr.*`) is refused before it is sent when its path holds an encoded `/` or a `.` / `..` part. A Kubernetes name never holds these. | `test_connectors_k8s_path_parts.py` |
| `winsrv.service.start` / `stop` / `restart` with `name="*"` acted on every service. These cmdlets read `-Name` as a wildcard pattern, so `Stop-Service -Name '*'` also stops the SSH service. | `connectors/winsrv/ops_services.py` | medium | The three writes refuse `*`, `?`, `[` and `]` in the schema and again in the handler. The read `winsrv.service.get` keeps its schema. | `test_connectors_winsrv.py` |
| `hyperv.power.start` / `stop`, `hyperv.export.vm` and `hyperv.checkpoints.create` / `revert` / `delete` with `vm_name="*"` acted on every VM; `checkpoint_name="*"` acted on every checkpoint. `Remove-VMSnapshot -Name '*' -VMName '*'` deletes every checkpoint of every VM. The first pass of this sweep marked these modules clean; the second provider's review found the miss. | `connectors/hyperv/ops_power.py`, `ops_export.py`, `ops_checkpoints.py` | medium | The six writes refuse `*`, `?`, `[` and `]` in `vm_name` and `checkpoint_name`, in the schema and again in the handler. The reads keep their schemas. The check is shared with winsrv (`refuse_ps_wildcard` in `_shared/pwsh.py`). | `test_connectors_hyperv.py` |
| A systemd unit name that starts with `-` was read by `systemctl` as an option. `linux.service.status` (a safe read) with `unit="-H<user>@<host>"` made the target host open SSH to a host the caller picked. | `connectors/linux/ops_host.py` (`UNIT_NAME_PATTERN`) | low | A unit name may not start with `-`. The same pattern is used by `linux.service.control`, `linux.journal.*` and the inspect ops. | `test_connectors_linux.py` |

The Kubernetes check also refuses a name or namespace of `.` or `..`. Such
a value dropped a part of the path (for example `k8s.delete` with
`name=".."`). That lead had no proof on a live API server, so it is not
counted as a finding.

### Open

Three findings have one root cause: in one kind of approval preview, a value
that looks like a secret can hide more text than the secret. They were
reported privately, as `SECURITY.md` asks, and are fixed in a separate pull
request. This file gets the details when that fix is merged.

## Audited modules

"Clean" means the auditor read the code and found that each caller or vendor
value is quoted, encoded, checked against a full pattern or a fixed list, or
sent as data (base64, standard input, a bound parameter), before it reaches
the command, query or path.

### Shell commands over SSH

| Module (under `connectors/`) | How values are protected | Verdict |
|---|---|---|
| `adapters/ssh.py` | Takes a ready command; standard input is raw bytes | clean |
| `linux/_sudo.py`, `rke2/_sudo.py`, `bind9/connector.py` | Only a byte count is in the command; script and password go on standard input; a password with a line break or NUL is refused | clean |
| `linux/connector.py`, `linux/ops_firewall.py` | Fixed commands | clean |
| `linux/ops_host.py` | Full patterns plus `shlex.quote`; sysctl keys and host names may not start with `-` | fixed (unit name, above) |
| `linux/ops_diagnose.py`, `linux/ops_file.py`, `linux/ops_inspect.py`, `linux/logs_journal.py`, `linux/ops_logs_read.py`, `linux/logs_file.py` | Full patterns, `shlex.quote`, paths kept inside fixed folders and checked again on the host, `--` before paths | clean |
| `linux/ops_user.py`, `linux/ops_power.py`, `linux/ops_packages_write.py`, `linux/packages_parse.py` | Full patterns; values start with a letter or digit; package data read from the host is checked again | clean |
| `linux/ops_firewall_rollback.py`, `linux/ops_write.py` | Rule sets, file content and scripts as base64; paths kept inside fixed folders; values from fixed lists | clean |
| `linux/script_preview.py` | — | open (see "Open") |
| `linux/secret_endpoint.py`, other `linux/` modules | Owner pattern, value as base64, inner script takes `$1`/`$2`; the rest build no command | clean |
| `bind9/_atomic.py`, `bind9/ops_record.py`, `bind9/ops_record_delete_preview.py`, `bind9/ops_zone.py`, `bind9/topology.py`, `bind9/ops_config.py`, `bind9/_served_check.py` | `shlex.quote`; DNS names checked in the schema and the handler; IPs parsed; paths kept inside the config folder by text and by `realpath` | clean |
| `rke2/_rke2_bin.py`, `rke2/ops_read.py`, `rke2/ops_write.py`, `rke2/ops_snapshot.py` | Every argument quoted; fixed lists; paths kept inside the config folder; content as base64 | clean |
| `pfsense/ops_write.py`, `ops_delete.py`, `ops_filter_rule.py`, `ops_user_write.py`, `ops_openvpn_user.py`, `ops_openvpn_csc.py`, `ops_openvpn_rule.py` | Full patterns or standard IP/port forms, PHP single-quote escaping, heredoc with a quoted end marker, script names cleaned | clean |
| `pfsense/ops_openvpn.py`, `ops_diag.py`, `ops_config_history.py` | Full patterns, `shlex.quote`, values cannot start with `-` | clean |
| `pfsense/openvpn_config.py`, `_topology.py`, `connector.py`, `ops_read.py`, `ops_mgmt_flow.py`, `ops_config_reads.py`, other `pfsense/` modules | Fixed commands; caller values only filter parsed XML in Python | clean |

### Program arguments and other transports

| Module (under `connectors/`) | How values are protected | Verdict |
|---|---|---|
| `kubernetes/ops_exec.py` | Argument list over the websocket, never a shell string | clean |
| `kubernetes/kubeconfig.py`, `kubernetes/kubeconfig_schema.py` | Exec plugins, auth providers and file references are refused | clean |
| `kubernetes/_apply_manifest.py`, `kubernetes/ops_write_dangerous.py` | Parsed only; the kind must match the server's resource | clean |
| `kubernetes/ops_write_preview.py`, `kubernetes/op_classes.py` | — | open (see "Open") |
| `freeipa/rpc.py`, `reads.py`, `writes.py`, `identity_writes.py`, `access_writes.py`, `host_create.py`, `scripts/join-client.sh` | JSON-RPC with fixed option names; host names by DNS pattern; the script reads only quoted environment values | clean |
| `inventory/source_proxmox.py`, `source_hyperv.py`, `source_hosts.py`, `ops.py`, `export.py`, `inventory_load.py` | Child calls go through the normal call path and its checks | clean |
| `net/allowlist.py`, `http_probe.py`, `tls.py`, `ntp.py`, `icmp.py`, `ssh_keyscan.py`, `fingerprint.py`, `ops.py` | A host must be on the allowlist exactly; the dialed host is the checked host; each redirect is checked again | clean |
| `hetzner_robot/connector.py`, `hetzner_robot/_topology.py` | Paths through the shared path filler; ids forced to integers; flat form bodies | clean |
| `mail/transport.py`, `mail/allowlist.py`, `mail/ops.py` | Subject has no line break; recipients pass a strict allowlist | clean |

### PowerShell

| Module (under `connectors/`) | How values are protected | Verdict |
|---|---|---|
| `_shared/pwsh.py` | Script sent as `-EncodedCommand` (the SSH shell never reads it); `ps_single_quote` doubles every kind of single quote; secrets on standard input; `refuse_ps_wildcard` for `-Name` patterns | clean |
| `winsrv/ops_services.py` | Single-quoted | fixed (wildcard, above) |
| `winsrv/connector.py`, `ops_system.py`, `ops_hardware.py`, `ops_features.py`, `ops_localusers.py`, `ops_power.py`, `ops_time.py`, `ops_storage.py` | Single-quoted; numbers checked as integers in range; fixed lists; `shutdown.exe` message and `w32tm` peers checked by pattern | clean |
| `msad/connector.py`, `ops.py`, `ops_users.py`, `ops_groups.py`, `ops_computers.py`, `ops_ou.py`, `ops_ou_access.py`, `ops_password.py`, `ops_domain.py`, `ops_domain_config.py` | Single-quoted; AD searches pass the value as a variable in a script-block filter; the one LDAP filter takes a value from a fixed list; passwords on standard input | clean |
| `windows_dns/connector.py`, `ops.py`, `ops_zone.py`, `ops_record.py`, `ops_record_remove_preview.py`, `ops_zone_settings.py`, `ops_forwarder.py`, `topology.py` | Single-quoted (zone names from the host too); IPs parsed; fixed lists | clean |
| `wsfc/connector.py`, `ops.py`, `ops_resources.py`, `ops_groups.py`, `ops_nodes.py`, `ops_cluster.py`, `ops_witness.py` | Single-quoted; fixed lists; report name by pattern | clean, but see "Not yet checked on a real host" |
| `hyperv/ops_power.py`, `ops_checkpoints.py`, `ops_export.py` | Single-quoted; writes refuse a wildcard name; export paths must start with a drive letter | fixed (wildcard, above) |
| `hyperv/connector.py`, `ops.py`, `ops_vms.py`, `ops_guest.py`, `ops_host.py`, `ops_disks.py` | Single-quoted; disk paths must start with a drive letter; parent paths from the host checked again; reads only | clean |

### SQL and query languages

| Module (under `connectors/`) | How values are protected | Verdict |
|---|---|---|
| `postgres/queries.py`, `session.py`, `query_guard.py`, `connector.py`, `ops.py` | Bound parameters; the free query must start with a read word, passes a deny list over every word, runs as one prepared statement in a read-only transaction, and a superuser login is refused by default | clean |
| `mssql/session.py`, `queries.py`, other `mssql/` modules | Names bracket-quoted (`]` doubled); other values bound | clean |
| `mongodb/session.py`, `mongodb/queries.py` | A fixed list of read commands; names passed only as driver values | clean |
| `loki/connector.py`, `loki/read_only.py`, `tempo/connector.py`, `tempo/read_only.py`, `prometheus/connector.py`, `prometheus/ops_read.py` | LogQL, TraceQL and PromQL sent only as query parameters; path parts encoded; passthroughs allow GET only under a fixed prefix and follow no redirect | clean |
| `spaces/` modules, `targets/` modules | Database access through the ORM; the two text fragments use bound parameters | clean |

### URL paths

| Module | How values are protected | Verdict |
|---|---|---|
| `operations/_branches.py`, `operations/_rfc6570.py` | Values percent-encoded; `?` and `#` always encoded | fixed (`.` part, above) |
| `connectors/adapters/http.py`, `connectors/profiled.py` | Base URL only from target fields; path stays relative; same-origin redirects only; pinned connection | clean |
| `connectors/_shared/microsoft_login.py`, `profile_auth.py`, `login_redirect.py`, `http_client.py`, `fingerprint.py`, `pinned_transport.py` | Token URLs only from admin data; no caller values in URLs | clean |
| `connectors/keycloak/_paths.py`, `secret_endpoint.py` and all handlers | Every value encoded, `.` too; the exact set of placeholders is required | clean |
| `connectors/vault/` modules, `connectors/secret/vault_endpoint.py`, `vault_target_endpoint.py` | Name patterns refuse `/`, `.`, `..`, `?`, `#`, `%`; KV paths must stay under the tenant prefix with no dot parts | clean |
| `connectors/entra/_paths.py`, `_http.py`, `_paging.py`, `typed_reads.py` | Fixed paths; group ids must be GUIDs; next-page links checked for host, port, path and dot parts | clean |
| `connectors/azure/` modules | Name patterns cannot be `.` or `..`; values encoded; scopes stay inside the subscription; next-page links checked | clean |
| `connectors/github/composites/` modules, `github/workflow_check.py`, `github/connector.py` | Names checked (no `.` or `..`) and encoded; git refs checked by git's rules | clean |
| `connectors/harbor/` modules, `connectors/argocd/` modules, `connectors/rabbitmq/` modules | Values encoded; a `..` value only reaches a parent read or a path with no endpoint; the RabbitMQ passthrough must start with `/` and waits for approval | clean |
| `connectors/phpipam/` modules | Values encoded; ids are integers; IPs and networks parsed | clean |
| `connectors/gcloud/` modules | Every value must fully match a strict pattern | clean |
| `connectors/proxmox/` modules | Passthrough path relative only, no `..` or `//`, an allowlist of characters; writes wait for approval | clean |
| `connectors/kubernetes/ops_customresource.py`, `ops_core_objects.py`, `connector.py` | Values encoded by the client | fixed (`/` in a name, above) |
| `connectors/kubernetes/short_paths.py`, `ingested_paths.py`, `wcp.py` | No request building, or host and port only from the target | clean |

## Not yet checked on a real host

The first pass marked the failover cluster writes clean because Microsoft's
parameter tables say `Suspend-ClusterNode`, `Resume-ClusterNode`,
`Remove-ClusterNode` and `Move-ClusterGroup` take no wildcard in `-Name`.
The same tables say this for the Hyper-V cmdlets, and the `Remove-VMSnapshot`
docs show a `-Name` wildcard deleting every match. So the tables are not
proof. Whether `Remove-ClusterNode -Name '*'` acts on every node needs a check
on a lab cluster. Until then it is not counted as a finding.

## Checked, not a finding

- **NUL in a Postgres database name** can change the login user at the
  driver level. MEHO refuses a NUL in every parameter before any connector
  runs, so a caller cannot send it.
- **Tempo and Prometheus passthroughs** do not refuse every encoded dot
  form that Loki refuses. No other endpoint can be reached: the server
  answers with a redirect that MEHO does not follow, and the admin API takes
  POST only.
- **A trailing new line in some pfSense names** passes the check. It only
  breaks the command; the caller gains no code.
- **Operations made from a Kubernetes API file** encode `/` in a `{name}`
  value as `%2F` too. The API server would decode it, but other APIs need
  `%2F` in a value (for example a project path), so the shared path filler
  cannot simply refuse it. This needs a rule per API file and is a separate
  follow-up; no reproducer was written.
- **`k8s.exec` picks its pod by name prefix when it runs**, not when it is
  approved. This is not injection; it is a separate follow-up.
