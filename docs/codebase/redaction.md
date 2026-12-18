# Redaction (connector-boundary, tiered)

Initiative [#805](https://github.com/evoila/meho/issues/805) (G11.4 Safety,
C1) ships a sanitization middleware that redacts every connector response
before it reaches a caller or LLM. This document covers five landed
slices:

* The foundation
  ([#1070](https://github.com/evoila/meho/issues/1070)): declarative
  policy schema, Tier-1 named-pattern regex engine, named-pattern
  library.
* The connector-boundary wiring
  ([#1071](https://github.com/evoila/meho/issues/1071)): the
  middleware that `dispatcher._execute_and_audit_inner` calls before the
  reducer (`_reduce_or_error`) and that runs capture-raw → audit-raw →
  redact → reduce on every dispatch.
* The round-trip CI gate + shadow mode
  ([#1073](https://github.com/evoila/meho/issues/1073)): fixture-pair
  enforcement of policy correctness in CI, plus a policy-level
  `mode: shadow` flag for safe new-rule rollout.
* The Tier-2 Microsoft Presidio NER adapter
  ([#1072](https://github.com/evoila/meho/issues/1072)):
  capability-flagged free-text NER over policy-flagged fields,
  merging into the same manifest shape as Tier-1.
* The agent-invocation audit row + policy-replay sense
  ([#1074](https://github.com/evoila/meho/issues/1074)): per-tool-call
  audit rows fired from inside an agent loop are keyed by
  `agent_session_id`, carry `model` / `provider` / `cost`
  attribution in the JSON payload, and gain a second replay sense
  (`replay_policy`) that re-runs the recorded policy against the
  captured raw to detect regressions.

## Overview

A redaction **policy** is a YAML document declaring one or more
**rules**. Each rule binds a **named pattern** (a pre-compiled regex
known to the engine, e.g. `bearer_token`, `kubeconfig`, `uuid`) to an
**action** (`redact` / `mask` / `hash`) and optionally a **scope**
(connector_id, tenant, op) limiting which calls the rule fires on.

The **engine** walks a nested dict / list / str payload one time. At
each string leaf (or list of rows) it runs the rules in policy order,
each rule on the output of the rule before. So each node is visited
once, however many rules the policy has. The engine returns:

- `redacted` — same *nesting* as the input, but normalised to
  JSON-shaped containers: `Mapping` subtypes (e.g. `OrderedDict`,
  `defaultdict`) flatten to `dict` and `Sequence` subtypes (other
  than `str` / `bytes` / `bytearray`) flatten to `list`. Only string
  leaves change content; everything else is structure. The result is
  always JSON-serialisable so the downstream JSONFlux reducer can
  consume it without further shape-fixing. A list whose items are all
  strings (the `rows` of `linux.log.tail`, the lines of a ruleset) is
  matched as one text, joined with newlines, so a secret that spans
  rows (a PEM key: `BEGIN` row, body rows, `END` row) is found whole.
  The list keeps its length and every row keeps its place; a row
  inside a match loses only its part of the match. A match inside one
  row gives the same result as matching that row alone. Rows and
  matches are walked together once by index, so a long list with many
  secrets in every row costs about the same as its rows one by one.
  A list of two or more objects is walked object by object, with the
  rules in policy order, each at its own place. Each of the two
  private key rules (`pem_private_key_tail`, `pem_private_key`) runs
  as one scan per field over the text values of that field in every
  object, joined in list order. Every other rule checks each field by
  itself. A later rule sees the output of the earlier ones, as in one
  text. A value that is not a text (missing, `None`, a number) adds
  nothing to the join and stays as it is. So a key that a service
  prints one journal entry per line (`linux.journal.tail`, field
  `message`) is hidden in every entry it covers, and the other fields
  of each entry (time, unit) stay. No other rule sees the joined
  values. The manifest keeps its paths (`rows.3.message`) and its walk
  order.
  A list of two or more lists of one length is walked the same way,
  with the positions as fields, for the two key rules. Every other
  rule reads each inner list as one text, joined with line breaks, as
  for a list of texts, so a label in one position and its value in the
  next position are found (`["password:", "<value>"]`). So the `[time, line]` pairs of
  `loki.query` and `loki.query_range` (`data.result[].values`) give
  one text per position, and the line column is scanned as one text.
  Each stream of a Loki answer has its own `values` list, so a key in
  one stream hides no line of another stream.
  The two key rules also read each inner list as one text, in position
  order, as for a list of texts (`redaction/key_rows.py`), and a span
  found either way is hidden. A whole key inside one inner list is
  hidden there and is left out of the column scan, so a row with no
  key below it stays as it is. Part of a key inside one inner list is
  hidden there too. The row scan leaves it when the column holds that
  key whole, and the plain read (below) hides it. The entry time is
  left out of the row scan.
  A log read can return the newest entry first (Loki's default
  `direction=backward`). So an operation can say where the time of
  each entry is, with `declare_entry_time(key, op_ids)` in
  `redaction/entry_time.py`: a field name for objects, a position for
  lists. The Loki connector declares position 0 for `loki.query`,
  `loki.query_range` and `loki.get`. For such an operation the two
  private key rules join the entries oldest first: a list that goes
  from newest to oldest is read backwards, and a list in no time order
  is read sorted by time. Each entry is written back at its place in
  the answer, and the manifest keeps the answer's paths. When an entry
  has no time that is a number or a text of digits, the list order is
  used. The engine reads the declaration by the call's op id, so the
  answer, the audit replay and the trace of the call (the flight
  recorder passes the op id to `scrub_content`) all read the entries
  in the same order.
  The engine first reads the whole payload the plain way: every list
  in list order, with no time and no column read, each inner list on
  its own. Inside this read the `mask` of a key rule keeps the last 4
  characters, so a later rule sees the text as with any other masked
  rule; the answer never shows them. When the payload has a list that
  is read by column or in time order, or a key rule has the `mask`
  action, the engine reads the payload a second time, on its own, with
  the column and time read. A text that either read changes is hidden.
  A text that the two reads change in two ways is hidden whole, with
  the replacement of the `pem_private_key` rule (of the
  `pem_private_key_tail` rule in a policy without the first). When a
  key rule has the `mask` action, a text that only the plain read
  changes is hidden whole too, and so is every text for which the
  plain read records a key match, also a text that the two reads leave
  as it is (a key line that holds `*` in the payload).
  The audit record is the list of entries of the plain read, as it
  comes out. The other read adds an entry after all of them only for
  a rule and text with no plain-read entry; where both count a text, the
  plain read's count stands, also when the other read finds more there.
  Texts are told apart by their keys, also a key with a dot and an
  empty key. So the column read and the time order can only hide more.
  A time that the plain read hides (the time of an `END` line) is
  hidden too.
- `manifest` — a tuple of `RedactionManifestEntry` records, one per
  rule firing per leaf, carrying `rule`, `pattern`, `action`,
  `count`, `span`, `reason`, and `path`. The entries of the first
  rule come first, then those of the next rule, each in walk order.
  Entries that only the column or time read adds come after all of them. C1-b will persist this
  verbatim into the audit row.

The engine is **pure and side-effect-free**: no I/O, no logging, no
clocks. Identical inputs produce identical outputs (load-bearing for
the C1-d round-trip CI gate).

## Key types

All types are Pydantic v2 frozen models, defined in
`backend/src/meho_backplane/redaction/`.

| Type | Module | Role |
| --- | --- | --- |
| `RedactionAction` | `policy.py` | `Literal["redact", "mask", "hash"]` |
| `RedactionMode` | `policy.py` | `Literal["enforce", "shadow"]` (default `enforce`) |
| `RedactionScope` | `policy.py` | Optional connector_id/tenant/op predicate |
| `RedactionRule` | `policy.py` | One named-pattern → action binding |
| `RedactionPolicy` | `policy.py` | Versioned bundle of rules + a `mode` |
| `RedactionPolicyError` | `policy.py` | One typed exception for any parse / validation failure |
| `RedactionManifestEntry` | `engine.py` | One manifest row (rule, pattern, action, count, span, reason, path) |
| `RedactionResult` | `engine.py` | Engine return value: `redacted` + `manifest` |
| `SecretFinder` | `patterns.py` | A named pattern written as code: `secret_spans(text)` returns the spans to replace. `patterns.secret_spans(pattern, text)` gives the spans of any named pattern, regex or finder |
| `BindKeySecretFinder` | `bind_secret.py` | The `bind_key_secret` finder: reads BIND comments and quoted strings the way BIND does |
| `UrlSecretFinder` | `url_secret.py` | The `url_secret` finder: reports the user part and the secret query values of each URL in a text |
| `hide_address_secrets`, `holds_address_secret`, `address_texts` | `address_secret.py` | Find and replace the secret parts of an address in the inputs of a call, in values and keys at any depth: what `UrlSecretFinder` reports, a user name and a password before the host of an address with two slashes or with no scheme, a user part alone after two slashes, also for each address of a list, and a secret query value after `;`. A map keeps every entry when two keys read the same after the replacement. The approval queue uses them for the stored request and its card (see [approvals.md](approvals.md)) |
| `COMMAND_SECRET` | `command_secret.py` | The `command_line_secret` finder: reports a password that stands as one plain word on a command line (see "A password on a command line" below) |
| `SHELL_TOKEN` / `takes_password_after_p` | `shell_words.py` | The one shell word reader, and the list of programs that take a password after `-p`. `command_line.py` and `command_secret.py` both use it |
| `read_programs` | `command_program.py` | The one answer to "which word is the program of this command?", for a shell command string and for a container command list. The command preview and the Kubernetes command line use it for the SNMP community after `-c` |
| `hide_command_text` / `hide_shell_script` | `command_line.py` | Hide secret values on a command line or in a shell script, word by word (`PGPASSWORD=...`, `--password x`, `curl -u user:...`). Used by the `k8s.job.create` / `k8s.cronjob.run` and `linux.script.run` approval previews. In a script, `-p` is a secret flag only for `sshpass`, `mysql*`, `mariadb*`, `mongo*` and a command with the word `login` (`docker login`) |

`PATTERN_NAMES` (`patterns.py`) is the source of truth for the named
catalogue; the policy schema validates `rule.pattern` against it at
parse time.

## Control flow

```
                          parse_policy(yaml_str)
                          load_policy_yaml(pkg, file)
                                    |
                                    v
                          +-------------------+
                          | RedactionPolicy   |   immutable, frozen
                          | (rules in order)  |
                          +-------------------+
                                    |
       connector response  ─┐       |
       (dict / list / str)  │       v
                            └─►  redact(payload, policy,
                                        connector_id, tenant, op)
                                          |
                                          v
                              1. keep the rules whose
                                 scope.matches(...)
                              2. walk dict/list/str leaves once
                              3. at each str leaf, for each rule
                                 in policy order:
                                    pat.finditer(leaf)
                                    pat.sub(replacement, leaf)
                                    append RedactionManifestEntry
                                    to the rule's own list
                                          |
                                          v
                              RedactionResult(redacted, manifest)
```

The engine **never raises** for an input shape it can't redact
(numbers, booleans, `None`, bytes pass through). The single failure
mode is `KeyError` from `get_pattern(...)` when a `RedactionRule` was
constructed via `model_construct` against an unknown name; the policy
schema's `field_validator` rejects unknown names at load time, so
production traffic cannot reach that branch.

## Named-pattern catalogue

| Name | Targets |
| --- | --- |
| `authorization_header` | `Authorization: Bearer ...` / `Basic ...` header lines |
| `bearer_token` | Bare `Bearer <opaque>` outside an Authorization header |
| `jwt` | `ey<base64url>.<base64url>.<base64url>` three-segment tokens |
| `api_key` | Labelled credential pairs: `api_key`, `access_token`, `refresh_token`, `auth_token`, `session_token`, `token` (bare), `secret` / `secret_key` / `secret_id`, `private_key`, `password`, `passwd`, `pwd`, `pw` (`pw: ...`, `DB_PW=...`), `client_secret` — each followed by `=` or `:` and an 8+ char value. The label may follow `_` or `-` (`DB_PASSWORD=...`, `GITHUB_TOKEN=...`); a label glued to letters (`mypassword=`) does not match. A line whose first word (after spaces, any case) is `bindpw` or `rootpw` matches too, with no `=` or `:`: the nslcd and slapd configs write the label, a space and the value. The rest of that line is the value and is hidden whole; the label later in a line does not match |
| `vendor_token` | A vendor access token with a clear prefix (in the default policy and in the flight recorder policy), alone or inside a sentence, with no label needed. Each form is one entry of `VENDOR_TOKEN_SHAPES` in `patterns.py`: GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` and 20 or more letters or digits, and `github_pat_` + 22 letters or digits + `_` + 59 letters or digits), GitLab personal tokens (`glpat-` and 20 or more letters, digits, `_` or `-`), cloud access key ids (`AKIA` / `ASIA` and 16 capitals or digits), chat tokens (`xox` + one letter + `-`, a number, up to three more numbers and a last part of 20 or more letters or digits, also after `xoxe.`; the older bot form `xoxb-` + 8 to 14 digits + `-` + 18 to 26 letters or digits; the cookie `xoxd-` + 40 to 1000 letters, digits or `%` codes) and payment secret keys (`sk_live_`, `rk_live_`). A letter, a digit or `_` right before or after the token makes it part of a name, and it stays. Every repeat has an upper bound. A text with no clear prefix (a long hex text, plain base64, three random parts with two dots) is hidden only after a secret-like label or under a secret-named key: a long hex text is also a commit id or a checksum, and results show those whole. Runs after `api_key` in the default policy, so a `token=ghp_...` pair keeps the `api_key` label |
| `pem_private_key` | A PEM private key block, from the `BEGIN ... PRIVATE KEY` line to the matching `END` line (or to the end of the text when the `END` line is missing). When the lines of more than one key are mixed, every line from the first `BEGIN` line of the group to the `END` line that closes the last open key is hidden as one block; the rule keeps the number of open keys per label, so two keys of the same label count as two. A group with a key that stays open runs to the end of the text. Public keys and certificates do not match. Runs before `api_key` in the default policy, so a `private_key=-----BEGIN ...` pair loses the whole block |
| `pem_private_key_tail` | The rest of a PEM private key whose `BEGIN` line lies before the text, as in a log read that returns a window (the last lines, a time range, or an answer cut from the front at a size limit) and starts inside a key. An `END ... PRIVATE KEY` line with no `BEGIN` line of the same label before it shows that the text before it is inside that key. The rule hides the text from its start up to and including the last such `END` line; the text after it stays. An `END` line closes one open key of its label (the rule keeps the number of open keys per label), so a later `END` line of that label with no open key of that label ends a tail again. When such an `END` line lies inside a group of other keys, the hidden part runs on to the `END` line that closes the last open key of that group, or to the end of the text when a key of that group stays open. Runs right before `pem_private_key` in the default policy. Neither rule is a regex: both are a `SecretFinder` in `patterns.py` and each runs the same shared code over the `BEGIN` and `END` lines of the text on its own, so the scan time grows in step with the text length, also with many keys open. It does not judge text by its shape: the rule works on the `END` line, so a read that holds neither the `BEGIN` nor the `END` line of a key gives it nothing to find. `END CERTIFICATE` and `END PUBLIC KEY` lines hide nothing. Rows that are plain strings (`linux.log.tail`, `k8s.logs`) are one text for the engine. In a list of objects each field is checked by itself, and a key block that runs over several entries (`linux.journal.tail`, field `message`; `pfsense.openvpn.log`, field `line`) is hidden in all of them. So the key rows and the `END` row become the marker, the rows after it stay, and the other fields of an entry (time, unit) stay |
| `kubeconfig` | YAML kubeconfig blobs (`apiVersion: v1` + `kind: Config`) |
| `password_hash` | A crypt(3) password hash as in `/etc/shadow`: `$1$`, `$2a$`/`$2b$`/`$2x$`/`$2y$`, `$5$`, `$6$`, `$7$`, `$y$`, `$gy$`, `$sha1$`, `$argon2id$`/`$argon2i$`/`$argon2d$`. The match stops at `:`, so the other `/etc/shadow` columns stay readable |
| `ceph_key` | A Ceph key with its label, as in a keyring file (`key = AQ...==`) and in `ceph auth ls` / `ceph auth get` output (`key: AQ...==`). The value starts with `AQ` (the fixed first bytes of a Ceph key in base64) and is at least 32 characters long, so `key = <path>` and short `key` settings do not match. The value shape decides, so the label may be quoted, as in the JSON output of `ceph auth get -f json` (`"key": "AQ...=="`), or be the end of a longer name (`CEPH_KEY=AQ...==`). The whole `key = value` pair is replaced, like `api_key` |
| `bind_key_secret` | The value after the `secret` keyword in a BIND `key` block (`secret "<base64>";`, TSIG and rndc keys) and after `cookie-secret` in the `options` block, with or without quotes, also when BIND comments (`/* */`, `//`, `#`) sit between the keyword and the value; the keyword and the comments stay so the file stays readable. Not a regex: `bind_secret.py` first splits the text into comments, quoted strings and code the way BIND's lexer does, then reads the value only inside the same scope. So a `secret` word in a comment can never reach past that comment, a commented-out key block is still hidden, an old secret in a comment between the keyword and its value is hidden together with the value, a key *name* like `"transfer-secret"` or `"my secret"` is never the keyword, and a `#` or `//` inside a quoted string does not start a comment (#4617, #5342 review). A quoted value must be base64 or hex. A value without quotes must be followed by `;` or a comment |
| `url_secret` | The secret parts of a URL in text, for example a signed download link. The user part before `@` (`user:password`) and the value of each query parameter whose last word is `sig`, `signature`, `credential(s)`, `token`, `secret`, `password`, `passwd`, `pwd` or `apikey`, or that ends in `api_key` (S3 `X-Amz-Signature` / `X-Amz-Credential` / `X-Amz-Security-Token`, Azure SAS `sig`, Google `X-Goog-Signature` / `X-Goog-Credential`). The name is read decoded, and `&amp;` counts as `&`. Only the values are replaced, so the host, the path and the other parameters (such as the expiry time) stay readable. A value that already is a complete `[REDACTED:...]` placeholder (a JWT hidden by the `jwt` rule) is left alone. In the default policy and in the flight recorder policy this rule runs before `api_key`: it reads a query value to its end (`&` or `#`), also past an apostrophe, where the `api_key` rule would stop and take the parameter name with it, so a `token=` value in a link gets the `url_secret` label. Not a regex: `url_secret.py` finds each URL and splits it once. A URL ends at white space, a double quote or an angle bracket. An apostrophe is part of the URL (`/it's/file`, `note=o'clock`); a link written in single quotes ends at its closing quote, the last apostrophe before the end of the URL or before the opening quote of the next link (`['https://a','https://b']` is two links). That apostrophe closes the link only when no `@ / ? & = #` follows it; otherwise it is inside the link (`'https://h/f?q=it's&sig=...` with no closing quote is one link). Each link is read once by its position in the text, so the scan time grows in step with the text length. A secret in the path of a link has no name and is not found |
| `command_line_secret` | A password that stands as one plain word on a command line: after a long option such as `--password` or `--client-secret=`, after a short option of a known tool (`sshpass -p`, `mysql -p<value>`, `sqlcmd -P`, `ldapsearch -w`, `curl -u user:<value>`, `smbclient -U user%<value>`), or after an environment-style name such as `DB_PASS=`. Only the value is replaced; the option name and the other words stay. Runs after `api_key` and `vendor_token`, and leaves a value that holds a mark alone, so where those rules hide a value the answer is the same as before. Not a regex: `command_secret.py`. See "A password on a command line" below |
| `uuid` | RFC 4122 canonical 8-4-4-4-12 hex |
| `ipv4` | Dotted-quad with 0-255 per-octet bounds |
| `ipv6` | Full + compressed RFC 5952 forms |
| `fqdn` | ≥2 labels with non-numeric TLD start |

The `api_key` rule skips a value that already is a complete
`[REDACTED:...]` placeholder (`password: [REDACTED:param_name]`), so an
earlier pass (the engine itself, or a connector's own scrub) is not
redacted a second time and loses its label. Only a complete placeholder is skipped: a name
between `[REDACTED:` and `]`, and the value ends there. A value that
only starts like one (`[REDACTED:made-up`) or goes on after the `]`
(`[REDACTED:x]made-up`) is redacted whole.

The `api_key` rule also skips a value made only of mask characters:
`*`, `•`, `●` and `·` (`MASK_CHARS`, defined in `command_secret.py` and
imported from `patterns.py`). A tool that reads a
password prints one of them for each key, and that is not a secret. A
value that goes on after the masks (`****abc123`) is redacted whole.
The upload check of the session store uses the same characters, so such
a value does not send an upload to quarantine.

The secret-*value* part of `authorization_header`, `bearer_token`,
and `api_key` consumes any non-whitespace, non-quote byte
(`patterns.py::_VALUE_CHARS`, bounded by `_VALUE_MAX`): the value is
captured to its natural delimiter — whitespace, closing quote, or end
of blob. The earlier alphanumeric-plus-`. _ - + / =` class stopped at
the first punctuation byte, so a value like `P@ssw0rd!withMore` was
matched only partially (tail leaked) or not at all (whole value
leaked). The labelled-context requirement, not the value alphabet, is
what keeps opaque IDs (Git SHAs, build hashes) from false-positiving.

The engine replaces the whole match of a regex pattern. Five named
patterns, `bind_key_secret`, `url_secret`, `pem_private_key`,
`pem_private_key_tail` and `command_line_secret`, are code instead of a regex: a
`SecretFinder` (`patterns.py`) with one method, `secret_spans(text)`,
that returns the `(start, end)` of every secret. The engine replaces
only those spans and reports the first one in the manifest, so the
`secret` keyword and any BIND comments around the value stay readable.
`bind_secret.py` holds the BIND finder and `url_secret.py` the URL finder
(`UrlSecretFinder`). The BIND finder keeps every scan linear: a
comment or quote that never closes is looked for once, so a payload
full of `/*` or `"` cannot keep the middleware busy.

Calibration notes (over-match vs under-match) are inline in
`patterns.py`. The Tier-1 posture deliberately leans toward
**over-redaction**: a false positive on a benign UUID is recoverable
via a scoped rule, but a missed secret is the failure the parent goal
(#800) cannot accept.

Beyond the connector-*result* boundary, the dispatch **error
builders** (`operations/_errors.py`) route every free-text diagnostic
they emit — `extras.exception_message`, `extras.upstream_message`,
`extras.upstream_fault.type` / `.faultstring`,
`extras.detail`, and the `error` summary tails built from them —
through `_sanitize_free_text`: a Tier-1 pass with the packaged
default policy (pinned via `get_default_policy()`, deliberately
bypassing the resolver override table so a registered shadow-mode
policy cannot disable it), followed by the length cap (256 chars, or
2 KB for upstream body text, #3567). Redaction
runs **before** the cap so a secret straddling the cap boundary
cannot survive truncation as an unmatchable cleartext fragment.
Since #5031 the same sanitizer first replaces the value of each quoted
secret-named pair in the text (see "Errors, diagnostics and saved test
captures" below).

## One list of secret shapes

The named patterns above, in the order of the default policy, are MEHO's
one list of secret shapes. These places use it:

* the stored result of a call and the parameters on an approval card, through
  the default policy;
* the free-text check `contains_secret`, through `secret_shape` in
  `redaction/secret_shapes.py`. The settings file import, the settings file
  export and the reason of a policy edit use it;
* the command preview of an approval card (`command_line.py`), the check of a
  knowledge page from outside (`kb/secret_check.py`) and the check of an
  uploaded session file (`session_store/secret_check.py`), through
  `listed_patterns` in `secret_shapes.py`. A place that leaves a shape out
  names it there, with the reason. The command preview leaves out the shapes
  whose match holds a label (`api_key`, `Authorization:`, `Bearer`),
  the link rule (it has its own, which keeps the user), `kubeconfig`, and
  `pem_private_key_tail` (a command is shown whole, so a key in it starts with
  its `BEGIN` line).

  The shared table of secret shapes (`tests/test_secret_shapes_table.py`) is
  the exact list of the BIND key and Ceph key forms that the command preview
  and the secret checks find. Examples, each a row of the table (`<key>`
  stands for the made-up key of the row):
  * `key "rndc-key" { algorithm hmac-sha256; secret "<key>"; };`: row `BIND key hmac-sha256 ends in =`;
  * `key "k" /* c */ { algorithm hmac-sha256; secret "<key>"; };`: row `BIND key in a script, a block comment before the brace, plain`;
  * `options { cookie-secret /* c */ "<key>"; };`: row `BIND key in a script, a comment after cookie-secret, plain`;
  * `echo "key \"k\" { algorithm hmac-sha256; secret \"<key>\"; };" > rndc.key`: row `BIND key in a script, echo with escaped quotes, plain`;
  * `sed -i 's/secret ".*";/secret "<key>";/' /etc/bind/rndc.key`: row `BIND key in a script, a lone secret line, plain`;
  * `key = <key>`: row `Ceph key that holds pwd`;
  * `key: <key>`: row `Ceph key that holds key`.

  The rows of `COMMAND_ROWS` in the same table are examples of the
  SNMP commands whose community the command preview, the approval page of a
  script, a container command line and the manifest check of `k8s.apply`
  hide, and of the commands that they show as they are. Examples, each a row of
  the table (`<community>` stands for the made-up value of the row):
  * `snmpwalk -v2c -c <community> agent.example.test`: command row `after -c`;
  * `env LC_ALL=C snmpwalk -v2c -c <community> agent.example.test`: command row `after env and a variable`;
  * `kubectl exec poller -- snmpwalk -c <community> agent.example.test`: command row `after kubectl exec`;
  * `ssh poller.example.test snmpwalk -c <community> agent.example.test`: command row `after the host of ssh`;
  * `kubectl exec snmpwalk -- sh -c "id"`: command row `a pod with the name of a tool`;
  * `grep snmpwalk -c /var/log/messages`: command row `a search word`.

  The knowledge page check refuses a page
  with a BIND key secret and names the rule and the line. It leaves out
  `kubeconfig`. The session upload check leaves out `pem_private_key_tail`: it follows the `BEGIN` and
  `END` lines of a key over the parts of a file itself.
  All three leave out `command_line_secret`: the command preview has its own
  word-by-word rule for options, product pages show example commands, and the
  Go copy of the session upload check has no copy of this finder;
* the check of `meho sessions push` on the laptop, in Go
  (`cli/internal/cmd/sessions/secretcheck.go`). Go cannot read the Python
  list, so the Go file keeps a copy of `VENDOR_TOKEN_SHAPES`.
  `tests/test_secret_shapes_go_list.py` fails when the two lists differ.
  The Go check also keeps the two token patterns of the CLI of v0.48.0, with
  their names, so an open session keeps its bytes after an upgrade. Its
  name rule for a JSON key (`isSecretKeyName` in `secretname.go`) is a Go
  copy of the server's rule for an upload (`is_secret_key_name` in
  `session_store/secret_check.py`: the check's own name list or the shared
  name rule below), with the same word lists and the same split of a name
  into words (camel case, `_`, `-`, `.`). One table of names with the
  answer, `cli/internal/cmd/sessions/testdata/secret_names.json`, is read
  by `tests/test_secret_name_shared_table.py` and by `secretname_test.go`,
  so the two rules give the same answer for each name. The Python test also
  fails when a name of `test_secret_name_new_fields.py`, or a word of the
  shared rule's lists, has no name in the table, and the Go test fails when
  a JSON key in the strings of the Go check tests is not in the table. A
  new name goes into that one table. Its `unsureSecret` reads the label
  `pw:` too.
  A value there holds the session back as unsure; the bytes that the check replaces stay the same.

`tests/test_secret_shapes_sweep.py` (and `secretcheck_sweep_test.go` for the
Go check) keeps the vendor token patterns of v0.48.0 as fixed text. It runs
made-up values through each place and fails when a place does not hide a
value that the old pattern of that place hid. Some forms that are not real
token forms are left out for the command preview, on purpose; the test holds
them.

Each shape has two answers: is it hidden, and is it refused. The approval
card and the stored result hide every shape of the list. The free-text check
refuses only a shape that is surely a secret:

* a vendor access token (`vendor_token`);
* a link that holds a password (`url_secret`, only the `user:password@`
  part of a link);
* a full key block: a `BEGIN ... PRIVATE KEY` line and a later `END` line;
* a JWT whose first part decodes to JSON with an `alg` field;
* base64 that decodes to a key: a raw key of a usual size, a DER private
  key, or a text that holds a full key block or such a JWT.

Every other shape of the list is hidden only: it needs a label or a key
name to be a secret, and normal text can look like it. `REFUSED_PATTERNS`
in `secret_shapes.py` names the patterns of the list that are refused.

These texts stay as they are, with the reason in `secret_shapes.py`: a key
block with a lower-case label (key files use upper-case labels), base64 of a
label and a value (a short base64 text is often a normal id), and base64
right after `=` or `:` (the form of a checksum, `sha256:...`).

A new shape is a named pattern here, a rule in `policies/default.yaml`, and
one row of `tests/test_secret_shapes_table.py`. A new vendor token form is
one entry of `VENDOR_TOKEN_SHAPES` and the same entry in the Go list. The
table test checks every shape in every place (hidden, and refused or not,
and for the command preview, the knowledge page check and the session upload
check, caught or not): alone, inside a sentence, and after a secret-like
label. It also checks that every rule of the default policy has a row.
The made-up values come from one fixed seed, set again before each test, so
every run checks the same values. Fixed rows
keep BIND key commands whose base64 value ends in `=` or `==`, for each HMAC
algorithm BIND knows, in every place. Fixed rows also keep each example of
BIND keys and Ceph keys in the list above. A test checks that every example
in that list is a row of the table.

## A password on a command line

Log text, journal text and process lists show commands as they were typed.
The rule `command_line_secret` (`redaction/command_secret.py`) hides the
password in such a line and keeps the option name and the other words. It
reads the text line by line. It splits each line into shell words with the
one shell word reader of `redaction/shell_words.py` (the same reader as the
command preview of an approval card), and splits the words into commands at
the shell operators (`;`, `&&`, `|`). The value must be one plain shell
word: no quote, no `\`, no parts joined together.

Hidden forms:

* a long option whose last name word is `password`, `passwd`, `pass`, `pwd`,
  `passphrase`, `token` or `secret`, or whose name ends in `api-key`, with a
  space or `=` before the value (`--password VALUE`, `--client-secret=VALUE`,
  `--api-key VALUE`);
* a short option of a known tool, in the same command: `sshpass -p VALUE`;
  `-pVALUE` of a program that takes a password after `-p`
  (`takes_password_after_p`: `mysql`, `mysqldump`, `mariadb` and the others
  of that list); `-P VALUE` of `sqlcmd`, `bcp`, `osql` and `nsrsqlsv`;
  `-w VALUE` of `ldapsearch` and `ldapmodify`; the part after the first `:`
  of `curl -u USER:VALUE` or `--user USER:VALUE`; the part after the first
  `%` of `smbclient -U USER%VALUE`. A short option may carry the value glued
  to it (`-wVALUE`);
* an environment-style name that ends in `_PASS`, `_PWD`, `_PASSWORD`,
  `_SECRET`, `_TOKEN` or `_KEY`, then `=` and the value.

A word starts a program only in program position: at the start of a
command, after a command that runs the next one (`sudo -u root`,
`nice -n 5`, `timeout 5`, `env LANG=C`, `exec`), after `--`, or after the
words of a log line or a process list. It does not start a program as an
argument of a command that takes files or names (`find mysql -print`,
`sudo du mysql`), as the value of an option, glued to it or not
(`docker run --name mysql`, `curl -ureader:VALUE/login`), as the container
after `docker exec`, or inside a URL or a host path
(`https://example.test/login`, `${BASE_URL}/ldapsearch`,
`example.test/mysql`, `//h/mysql`). `curl` and `smbclient` run no other
program: a later word of their command starts no program, except right
after `--`. A path names a program by its last part, also when its first
part starts with a dot (`./mysql`, `.local/bin/mysql`). The option of a wrapper and its value
(`sudo -u root`) belong to the wrapper only. Each word gets a fixed number
of checks, however many tool names a line holds.

These stay as they are: a port or a folder after `-p` (`ssh -p 22`,
`mkdir -p a/b`), `-pthread`, paging tokens (`--next-token`, `NEXT_TOKEN`),
option names that start with `no`, `ask` or `skip` (`--ask-pass`), `_KEY`
names that hold no secret (`S3_KEY`, `PARTITION_KEY`, `GPG_KEY` and a few
more), an empty value, a value that starts with `-`, a shell variable
(`$DB_PASS`: it names where the password comes from), and a value that a step
before hid (a `[REDACTED...]` mark, `***REDACTED***`, or only mask
characters).

Places:

* hidden: the operation answer (`policies/default.yaml` and
  `policies/example.yaml`) and the trace (`_CONTENT_POLICY` in
  `flight_recorder/_content.py`). Broadcast messages and error texts that run
  through the default policy get the same answer. The rule runs right after
  `vendor_token`;
* not used: the command preview of an approval card, the knowledge page check
  and the session upload check (see "One list of secret shapes" above).

Each line is read once, word by word, so the time grows in step with the
length of the text. A 200,000 character line takes well under one second.

A separate task covers the harder forms: a quoted value, a value with escaped
characters or joined from parts, a value inside a JSON string, a value
whose quote runs over a line break, an ANSI-C quoted value (`$'...'`),
connection texts and a `password=` word outside an option, the database
login form with user, password and service, the text inside an XML element
named like a secret, tool names in capitals or with `.EXE`, a tool that
`find -exec` starts, a value that the `api_key` rule hides only in part,
and the three places that do not use this rule.

## The target's own login secret in an answer

A system can repeat the login MEHO sent it: a debug field, a URL with the
password in it, a refused `Authorization: Basic ...` header quoted back in
an error. The patterns above find a secret by its shape or its name. This
step finds it by its value. `redaction/active_secrets.py`:

- `remember_target_secrets(target, fields)` runs in both secret-store
  loaders of `connectors/_shared/vault_creds.py` (`load_basic_credentials`,
  `load_vault_secret_data`). It keeps, per target (tenant id and target
  id), each field with a secret name (`is_secret_param_name`: `password`,
  `token`, `api_key`, ...) and the Basic login text
  `base64(username:password)`. Each value is kept as read and without the
  spaces and line ends around it, and the Basic text is made from both.
  User names are not kept. A blank value is not kept.
- `scrub_target_secrets(answer, target)` runs on the connector's answer in
  the dispatcher (`_run_source_kind_branch`), before the redaction, the
  audit row and the caller see it. It also scrubs an `OperationResult` that
  a handler builds itself (`result`, `error`, `extras`; the status and ids
  stay). `scrub_error_result(result, target)` runs first in
  `_audit_error_and_return`, so every error result is covered. A kept
  value becomes `[REDACTED:target_secret]`, in texts and in text keys of a
  mapping. When two keys become the same text, the later one gets ` (2)`,
  ` (3)`, ... after it.
- Each value is looked for as is, JSON-escaped, URL-encoded and
  HTML-escaped (`secret_echo.secret_forms`). A value of 8 characters or more
  is replaced anywhere in a text. A shorter one is replaced where no letter,
  digit or `_` stands right before or after it: the password `admin` is
  removed from `user admin` but does not cut `administrator`. Places that
  overlap become one mark.
- A target keeps the values of its last 4 different reads, so the value of
  a secret that was just changed is still removed. At most 4096 targets
  keep values; the one used longest ago is dropped first. Until then a call
  on a cached login, which reads no secret, is covered too.
  `forget_target_secrets(target)` drops the values of one target.
- The values are kept per target, so a call never scrubs with another
  tenant's values: that would tell the caller that their text holds the
  other tenant's secret.

## Errors, diagnostics and saved test captures (#5031)

The secret removal also covers what is not a normal result: error texts,
HTTP diagnostics, traces and the test captures saved in the repository.

**One name rule for secret fields.** The Tier-1 patterns find a secret by
a label inside one string (`password=...`). A vendor answer often holds a
secret as a field: `{"password": "..."}`, or the same pair as JSON text in
an error body, where a quote sits between the name and the `:`.
`redaction/secret_fields.py` closes both cases:

- `scrub_secret_fields(node)` walks a dict / list / str. An entry whose key
  is a secret name gets `[REDACTED:param_name]` in place of its value
  (a whole sub-tree, too). Each string goes through the text step.
- A name/value pair counts as a secret field when its `name` is a secret
  name (`broadcast.events.is_secret_name_value_pair`). Some vendors list
  the fields of an object this way, `[{"name": "USER", "value": "root"},
  {"name": "PASSWORD", "value": "..."}]`, so the secret sits under the key
  `value`. The `value` of such a pair is replaced like the value of a
  secret-named key; a pair without a `value` key stays. Every walk of the
  name rule does this: this one, its text step (below), the default view of
  an answer (`scrub_secret_named_values`) and the params echo of a waiting
  approval.
- `scrub_secret_fields_in_text(text)` replaces the value of each quoted
  name-value pair whose name is a secret name. The name and the value may
  each use `"` or `'` (JSON `"name": "value"`, Python `'name': 'value'`,
  and Python's `'name': "it's"` for a value that holds a single quote), and
  the pair may be escaped JSON inside a JSON string (`\"name\": \"value\"`).
  A small scanner reads the value from the opening quote to the closing
  quote and steps over each escape, so a quote inside the value does not
  end it, and there is no length limit. The value may also be an object or
  a list (`"credentials": {"value": "..."}`, `"password": ["..."]`): the
  scanner walks it to its closing bracket (a bracket inside a quoted string
  does not count) and replaces the whole object or list with the quoted
  marker, as the walk does for data. A value with no closing quote or
  bracket (a diagnostic cut by a length cap) is replaced up to the end of
  the text. The text step knows the name/value pair object too: when the
  `name` member of an object is a secret name, the `value` member of the
  same object is replaced (`{"name": "PASSWORD", "value": "..."}`, also as
  Python text or escaped JSON). The two members may come in either order,
  with other members between them; a nested object's members do not count.
  A name is checked by what it says, not by how it is written: JSON may
  write a character as an escape (`"\u0050ASSWORD"` is `"PASSWORD"`), so
  the key of a field, the `name` string of a pair and the `name` and
  `value` member keys are decoded before the check.
  `iter_quoted_secret_fields(text)` lists the same pairs; the capture check
  uses it.

The name rule is the shared `broadcast.events.is_secret_param_name`
(`password`, `encryptedPassword`, `sessionToken`, `client_secret`,
`licenseKey`, `psk`, `sharedKey`, `secret_key`, ...), the one the
broadcast scrub and the approval echo use. The full word list:

- anywhere in the name: `password`, `passwords`, `passwd`, `pwd`,
  `passphrase`, `passphrases` (also written `pass_phrase`), `apikey`,
  `kubeconfig`;
- at the end of the name: `secret`, `secrets`, `token`, `credential`,
  `credentials`, `psk` (the pre-shared key of a VPN session), `preshared`,
  `pw` (`DB_PW`, `adminPw`), `cookie`, `cookies`, `otp`, `totp`, `hotp`
  (a one-time code) and `pin`. Followed by more words they name a setting
  and stay plain (`cookie_policy`, `pw_length`, `otp_enabled`,
  `pin_count`). A word that only holds these letters is another word
  (`pinned`, `opinion`, `spinner`). A `pin` after a certificate word
  (`ca`, `cert`, `certificate`, `tls`, `spki`, `pubkey`, or `key` after
  `public` or `pub`) is the fingerprint of a certificate that a connection
  checks (`tls_ca_pin`, `public_key_pin`), so it stays plain. Every other
  name that ends in `key_pin` is hidden (`key_pin`, `ssh_key_pin`,
  `secret_key_pin`, `private_key_pin`). On the approval card
  and in the stored request of a waiting call this holds for a number
  value too;
- a last word that ends in `password`, `passwords`, `passwd`,
  `passphrase`, `pw`, `cookie` or `cookies`: the password variables of
  database clients write the program and the word as one (`PGPASSWORD`,
  `SQLCMDPASSWORD`), and a name in capitals has no word boundary
  (`ADMINPW`, `USERPASSWD`, `SESSIONCOOKIE`). `PGPASSFILE` (a file path)
  and a last word that ends in `nopasswd` (`NOPASSWD`, a sudo setting)
  stay plain;
- the whole name `REDISCLI_AUTH` (the password variable of the Redis
  command line client);
- the pairs `api_key`, `access_key`, `private_key`, `encryption_key`,
  `license_key`, `licence_key`, `license_keys`, `licence_keys`,
  `product_key`, `secret_id`, `secret_value`, `secret_data`, `pass_phrase`
  anywhere in the name;
- the pairs `secret_key`, `shared_key`, `preshared_key`,
  `connection_string`, `connection_strings` only at the end of the name
  (`secret_key_ref` is the name of a Kubernetes Secret and stays plain).
  `pre_shared_key` ends in `shared_key`, and `license_key` counts
  anywhere. `pre_shared`, `otp_code` and `pin_code` count at the end of
  the name too;
- the device and protocol key pairs `authentication_key` and
  `privacy_key` (the SNMP keys), `auth_key`, `priv_key`,
  `community_string`, `community_strings`, `tacacs_key`, `radius_key`,
  `hmac_key`, `signing_key`, `store_key`, `application_key`,
  `snmp_community`, and an SNMP community named by its access
  (`read_community`, `write_community`, `ro_community`, `rw_community`,
  `read_only_community`, `trap_community`, also with `communities`) at
  the end of the name, or right before a last word
  `ref` (`auth_key_ref` is hidden; `auth_key_id` and
  `authentication_key_id` stay plain). The list is
  `_SECRET_KEY_FINAL_TOKEN_PAIRS`;
- the pair `shared_secret` anywhere in the name (`shared_secret_ref`);
- a name in capitals has no word boundary (`AUTHKEY`, `LICENSEKEY`), so a
  pair written as one word counts too: a final pair as the last word, any
  other pair as any word;
- a bare `community` field in an SNMP place
  (`broadcast.events.is_snmp_community_key`): next to a sibling field
  whose name has an `snmp` word (`snmp_version`, `snmpPort`), or anywhere
  under a key with an `snmp` word (`{"snmp": {"community": ...}}`,
  `{"snmpCommunities": [{"community": ...}]}`). Every walk over data
  asks it next to the name rule and carries the SNMP place down. The text
  step sees no parent or sibling, so it hides `snmp_community` but not a
  bare `community` key;
- the `value` of a name/value pair named `community`
  (`[{"name": "community", "value": ...}]`), in data and in text
  (`broadcast.events.is_secret_pair_name`): such a list gives the pair no
  SNMP sibling, and a setting named `community` there is the SNMP
  community;
- never hidden, whatever the rules say: `primary_key`, `partition_key`,
  `sort_key`, `key_id`, `public_key` (plain identifiers that end in a key
  word; the list is `_PLAIN_KEY_NAMES`).

A name whose last word is `ref` has no rule of its own. It follows the
rules above, so it is hidden when the rest of the name is a secret name
(`password_ref`, `apiKeyRef`, `private_key_ref`) and stays when it is not
(`secret_ref`). This change only hides more: every name that the rule
hid before is still hidden.

The rule is one table test, `test_secret_name_new_fields.py`: each secret
name in four spellings and with an SNMP prefix, each name that ends in
`ref` and is hidden (`_SECRET_REF_NAMES`) in four spellings, each plain
name in four spellings, checked in every place below and in the Keycloak
scrub. A new name is one new row.

The same rule serves the places that had a list of their own:

- The Keycloak approval previews and its trace
  (`connectors/keycloak/redaction.py`, `redact_preview_fields` and
  `redact_trace_fields`) hide the Keycloak field names and every name the
  shared rule marks (a flag or a number stays).
  One name is shown on purpose: `passwordPolicy`, the text of the realm's
  password rules (for example `length(8) and digits(1)`). It holds no
  password, and the approver needs to read it. `redact_preview_fields`
  hides it like any other name. Then the realm create card and the realm
  update card put it back with one shared helper
  (`connectors/keycloak/ops_write_realm_smtp.py::show_password_policy`):
  only a text value at the top level of the realm, and only after the
  value-shape pass checked it for secret-shaped text. A `passwordPolicy`
  deeper in the realm (for example in an identity provider config) stays
  hidden. The group, account, SMTP and rights cards do not carry it and
  still hide it. The trace hides it too.
- The Keycloak read results (`redact_secret_fields`) hide only the Keycloak
  field names. The dispatcher hides the shared names in the normal answer
  and keeps their values, so a call with `reveal_secret: true` from a
  value page of the web console still gets them.
- The secret query names of a link (`redaction/url_secret.py::is_secret_query_name`)
  are its own last words plus every name the shared rule marks.
- The pfSense config read (`connectors/pfsense/redaction_names.py`)
  checks the shared rule first, then its own lists for pfSense element
  names. It keeps its own lists because pfSense writes many secrets
  under names that no other place uses (`ipsecpsk`, `ldap_bindpw`).
- The secret check of an uploaded session file
  (`session_store/secret_check.py`) sends a file to quarantine when a
  JSON field, a name/value pair or a quoted pair in text has a name the
  shared rule marks, and also for its own words in `name=value` text.

Names are read in snake, camel and kebab case.
Numbers, booleans and `null` stay, except in the trace scrub: there a number
under a secret name is hidden too, as in the normal answer. A value an earlier step already masked
(`[REDACTED:...]`, a trace marker, `***`) stays, so its label is kept.

**Where it runs.**

| Place | What runs |
| --- | --- |
| Error free text (`operations/_errors.py::_sanitize_free_text`) | the text step, then Tier-1, then the length cap |
| Every error result (`dispatcher._audit_error_and_return` → `operations/_vendor_text.py::redact_error_result`) | the walk, then Tier-1 (default policy, pinned), over every string and field of `error`, `extras` and `result`; this covers the fields copied straight from the vendor (`validation_errors` of an HTTP 422, `permission_headers` of an HTTP 403), any field a connector adds, and the vendor's answer in `result` of an error a handler returns or of a multi-step operation's error envelope. If redaction fails, the result keeps only `error_code` and a fixed text: `result` and the result handle are dropped and `delivery` is `unavailable`. The audit row and the stored approval result get the cleaned copy. |
| Multi-step error envelope (`dispatcher._reduce_and_audit_composite_error` → `redact_error_payload`) | the walk, then Tier-1 (default policy, pinned), **before** the reducer stores the full envelope behind a result handle, so the stored rows, the handle's sample rows and the inline summary are all clean. The envelope went through the operator's own policy first, and a shadow-mode policy leaves every secret in place; the cleanup of the inline result runs later and cannot reach the stored copy. The audit row's `raw_payload` gets a fingerprint for every value this cleanup hid (`_protect_secret_values`). If this cleanup fails, the envelope is withheld like a reducer failure (`delivery` is `unavailable`), nothing is stored, and `raw_payload` is one fingerprint of the whole envelope. |
| Trace bodies and header values (`flight_recorder/_content.py::scrub_content`) | the walk (numbers under a secret name hidden too), then the trace's credential-shape policy, for every recorded request and answer body. That policy has the same patterns, in the same order, as the default policy of the normal answer (PEM private keys, password hashes, Ceph keys and BIND key secrets included), so a trace hides at least what the answer hides; `test_flight_recorder_trace_scrub_matches_answer.py` keeps the two lists equal |
| Params of a waiting approval request (`approval_queue.claim_resume` / `end_run_input`) | the name rule (`scrub_secret_named_values`) over `approval_request.params`, as soon as the run claim is won or the request ends without a run; the row keeps the secret fields only while MEHO still needs them to run the approved call. See [approvals.md](approvals.md#the-params-hash-on-requests-and-audit-rows). |

**The normal result path.** A secret-named field in a normal answer is
hidden for every operation by the same name rule, with the plain fields the
operation declared left in place (see "Secret-named fields in every answer"
below). The audit row's `raw_payload` keeps the answer for replay, with a
keyed fingerprint in place of each hidden value. The row of a multi-step error
envelope is stored the same way: the handler returned the envelope like a
normal answer. A connector's own trace mask
(`HttpConnector.trace_response_body`) still runs first.

**The shared test.** `backend/tests/test_redaction_planted_secrets.py`
plants a token, a password field and an encrypted password field. For
every registered connector it runs one made-up operation through the real
dispatcher: once with a normal answer and once for each error kind (HTTP
500, 422, 403 and 401 with a JSON body, a refused session login, a raised
error whose text holds the vendor's JSON or a Python dict, an error result
the handler returns with the vendor's answer in `result`, and a multi-step
operation's error envelope with the vendor's answer inside). It checks the
caller's result, the committed audit row and every MEHO log line. A second
test hands a normal answer and error answers, with an `Authorization`
header and a password in the request body, to the trace redaction
(`redact_span`) for every connector and checks the recorded span. The
normal answer holds the secrets as labelled text and as fields, and the
audit row is checked with its `raw_payload` for every answer. A new
connector is covered as soon as it is registered.

`backend/tests/test_operations_composite_error_redaction.py` drives the
multi-step error envelope through the real JSONFlux reducer under a
shadow-mode policy and checks the inline result, the handle's sample rows,
the stored rows and the audit row.

**The capture check.** `backend/tests/test_capture_secret_scan.py` scans
every saved test capture: each file under `backend/tests/fixtures/` and
`backend/tests/data/` that is not Python. It fails on:

- the marker of the planted values (`planted-secret-`), so a value planted
  by a test never ends up in a saved capture;
- common secret shapes: the Tier-1 credential patterns (not `kubeconfig`,
  which also matches any rendered `ConfigMap`), a private key block, an AWS
  access key id, GitHub and Slack tokens;
- a secret-named field with a value, as a quoted pair (JSON, Python with
  either quote, escaped JSON; found by `iter_quoted_secret_fields`), as an
  object or a list under a secret name (it counts when a string value
  inside looks like a secret), as YAML or as XML.

It skips values that are clearly not secrets: a `<placeholder>`, a masked
value, a `${...}` or `{{ ... }}` reference, a URL with no user part, a
value that names a secret field, and values shorter than 8 characters.
The redaction fixtures (`backend/tests/redaction_fixtures/`) are not
scanned: they hold made-up secret shapes on purpose. The check runs in the
required unit test job, and its own tests prove that it fails on a planted
capture.

## Action semantics

| Action | Replacement |
| --- | --- |
| `redact` | `[REDACTED:<pattern>]` (fixed marker; default) |
| `mask` | `*…*<last-4-chars>` (length-preserving; shape-correlatable). For the two private key rules (`pem_private_key`, `pem_private_key_tail`) every character of the match becomes `*`, so a key printed one entry per line shows no character of any line. Where the plain read finds the match (see the engine above), the whole text is hidden: every character becomes `*`, also the words around the match, or the text becomes the `pem_private_key` mark when that rule has the `redact` action |
| `hash` | `hmac-sha256:<first-12-hex-of-keyed-fingerprint(match)>` (stable inside one install; replay-correlatable) |

Choose `redact` for raw secrets, `mask` when downstream consumers
need to spot duplicates without seeing the value, and `hash` when an
audit replay needs to confirm the same identifier appears across
calls.

The `hash` action writes a keyed fingerprint, not a plain digest:
`engine.hash_replacement` calls `compute_value_fingerprint` in
`operations/_validate.py` (HMAC-SHA256 under the server key, the key
the audit params hash uses; see
[approvals.md](approvals.md#the-params-hash-on-requests-and-audit-rows)).
Equal values give equal strings inside one install. Without the server
key the string cannot be computed again from a guess, so a `hash` rule
on a credential pattern does not give away a short or common value.
The second-stage (Presidio) `hash` action calls the same function
through a Presidio `custom` operator, so both stages write the same
shape. The packaged policies use only `redact`; `hash` runs only for a
rule an operator writes. `test_redaction_hash_action.py` pins that the
string depends on the server key and never equals a plain SHA-256
prefix of the match.

## Connector-boundary middleware (#1071)

The middleware lives at
`backend/src/meho_backplane/redaction/middleware.py` and is the seam
the dispatcher imports. Its public surface is one function and one
return type:

| Symbol | Module | Role |
| --- | --- | --- |
| `apply_connector_boundary_redaction(raw, *, connector_id, tenant, op)` | `middleware.py` | Resolves the policy, normalises *raw*, applies the engine, returns a `RedactionMiddlewareResult`. |
| `RedactionMiddlewareResult` | `middleware.py` | Carries `raw` (JSON-normalised input), `redacted` (engine output), `manifest` (tuple of entries), `policy_id` (resolved policy's id). |
| `manifest_to_audit_payload(manifest)` | `middleware.py` | Serialises the manifest to a list of plain dicts so the audit insert accepts it without per-row Pydantic round-trip. |
| `normalize_for_audit(value)` | `middleware.py` | Coerces a handler return value to JSON-shaped containers (Pydantic models flatten, tuples / sets / bytes normalised). |

### Policy resolution

`resolver.py` answers "which policy applies to this call?" via a six-step
specificity ladder, from most specific to least:

1. `(connector_id, tenant, op)` — full-tuple override.
2. `(connector_id, op)` — per-connector, per-op (tenant wildcard).
3. `(connector_id, tenant)` — per-connector, per-tenant.
4. `connector_id` — per-connector default.
5. `tenant` — tenant-wide default across every connector.
6. `(None, None, None)` — wildcard global override registered via
   `register_policy(policy)` with no scope kwargs.

When no override at any of those six levels matches, the resolver
falls through to the packaged **default-safe** policy
(`policies/default.yaml`) — the conservative unconditional fallback.

The default-safe policy is the load-bearing guarantee: a connector
landing without a registered override **still gets credentials
stripped** (`authorization_header`, `bearer_token`, `jwt`, `api_key`,
`vendor_token`, `command_line_secret`, `pem_private_key`, `pem_private_key_tail`, `kubeconfig`,
`password_hash`, `ceph_key`, `bind_key_secret`, `url_secret`). Identifier patterns (`uuid` / `ipv4` / `ipv6` / `fqdn`)
are deliberately not in the default — most connector responses are
mostly identifiers, and a global default that redacts them would
blank operator-facing summaries. Operators wanting them at the global
level register a wider policy via `register_policy(policy)` (no
connector/tenant/op filter = global override; step 6 above). The
distinction matters: the registered wildcard policy fires *before*
the packaged default, so it can extend or replace the default's rule
set without touching `policies/default.yaml`.

Policy registration is process-global mutable state. Tests call
`clear_overrides()` in a fixture teardown to keep registrations from
leaking; production today runs without any overrides (per-tenant
policy authoring is a follow-on).

### Dispatcher integration

`dispatcher._execute_and_audit_inner` calls the middleware once per
successful handler return, between "handler returned a raw response"
and "JSONFlux reducer consumes it":

```
       handler returns raw payload
                   │
                   ▼
       _apply_redaction_middleware(raw, connector_id, operator, op_id)
                   │
                   ▼
          RedactionMiddlewareResult
            │ raw / redacted / manifest / policy_id
            ▼
       _reduce_and_audit_success → _reduce_or_error(raw=redacted, …)
                   │
                   ▼
       audit_safe(
           …,
           raw_payload=redaction.raw,
           redaction_manifest=manifest_to_audit_payload(redaction.manifest),
           redaction_policy_id=redaction.policy_id,
       )
```

The reducer (`JsonFluxReducer` in production, `PassThroughReducer`
in unit tests) sees the **redacted** payload; the caller and any
LLM consuming `OperationResult.result` therefore see redacted
strings. The raw payload only flows into the audit row, never out
of the dispatcher's `OperationResult`.

Middleware failures (regex compile error, default policy load
crash) are caught and converted to a structured `connector_error`
`OperationResult` so the dispatcher's never-raises contract is
preserved — a redactor failure must not leak raw payloads through a
500 with no audit record.

### Secret-named fields in every answer, `reveal_secret` for people and service principals

The Tier-1 engine matches only **labelled** secret shapes inside string
leaves (`password=…`, `Bearer …`); a structured `{"password": "<value>"}`
dict carries no label in the leaf, so the engine passes it through
verbatim. A vendor often returns a secret in exactly this shape, and a
secret read returns nothing else. The dispatcher adds a second layer,
`operations/_secret_values.py`, right after the connector-boundary
redaction (`dispatcher._protect_secret_values`), for **every** operation:

- **Default view** (`hide_secret_values`), what the caller gets unless a
  person or a service principal asked for the values:
  - `vault.kv.read` keeps the key names under `data` and hides every value
    (`[REDACTED:secret_value]`), whatever the key name is (`ssh_key`,
    `value`, `pin`, a number). `version` stays when it is a whole number
    or `null`; any other `version` is hidden like a value under `data`,
    and on the value page it never counts as a field with a value
    (`shown_field_names`). An answer of another shape
    is hidden whole. A deleted version answers with `data: null` and its
    version number: it has no value, so this answer stays as it is. MEHO
    keeps it only in its exact shape: the two fields `data` and `version`
    and no other, `data` is `null`, and `version` is a whole number or
    `null` (`true` and `false` are not whole numbers here).
  - `vmware.composite.vm.guest.env.read` keeps each variable name and hides
    the value (`NAME=[REDACTED:secret_value]`).
  - Every other operation, a secret read (a `credential_read` op, a class
    the connector declares in its own `op_classes.py`) or a plain read or write,
    built in or from a connector package: values under secret-shaped key
    names are replaced with `[REDACTED:param_name]`
    (`broadcast.events.scrub_secret_named_values(..., hide_numbers=True)`),
    numbers included; booleans and `None` stay. The name rule is
    `is_secret_param_name` ("One name rule for secret fields" above); the
    `value` of a name/value pair whose `name` is a secret name is hidden
    too. The default view also hides secret-named fields inside text
    values: a JSON or YAML file in a string, such as a ConfigMap entry or
    the last-applied note of kubectl (`redaction/secret_text.py`: the
    quoted-pair text step, then a YAML read that replaces each secret value
    in place; a YAML file inside a JSON note is read too). Two more steps
    (`redaction/secret_markup.py`) hide what the YAML read does not see:
    a comment line such as `# dbPassword: ...` in a YAML text (with the
    comment lines below it whose text after the `#` is indented deeper:
    a commented-out block value or a value over more lines), every
    `key: value` line of a text that does not read as YAML (the key bare
    or in quotes; the lines below a secret-named key that are indented
    deeper are hidden with the value; a quoted value ends at its closing
    quote, also when it holds an escaped quote (`\"` or `''`); a note after
    the value such as `# rotate monthly` stays, and so does a comment line
    below the key that is not part of a block value or of a quoted value
    that is still open, with its own secret-named value hidden; a byte
    order mark at the start of the text is skipped), and XML text: the text of a secret-named
    element (`<password>...</password>`, child elements and CDATA
    included; a closing tag closes the nearest open element with its
    name, tags inside CDATA are text, and the text of an XML comment is
    read on its own, in one pass, as comments do not nest), a
    secret-named attribute (`dbPassword="..."`), the `value` attribute and
    the text of an element whose `name` or `key` attribute is a secret
    name (`<add key="DbPassword" value="..."/>`), and the `<value>` child
    of an element whose `<name>` child is a secret name (the name/value
    form of many Java and Hadoop configuration files). The name of such a
    pair is read as XML text first, so a name in CDATA or with a character
    reference (`&#x50;`) is the same name. In a JSON text each
    string is read on its own, and as text: its escapes (`\"`, `\u003c`)
    are read before its XML. The XML step itself changes only the hidden
    value and keeps the other escapes of the string. When the YAML step
    also reads the JSON text, it writes the changed string back, and a
    `\u` escape can then become the plain character; the JSON still
    parses and means the same. A start tag and a closing tag in two
    different strings are no element. In a YAML text each value (with
    its key on the same entry) and each comment is read on its own in the
    same way, so a start tag and a closing tag in two different YAML
    values or comment lines are no element, and the keys and values
    between them stay. A text that is one complete XML document (such as
    one root element with `key: value` lines in it), or reads as neither
    YAML nor JSON, is read as XML whole, so an element over more lines is
    still hidden. These steps
    write the marker without quotes. A step that is too deep to read hides
    the whole text. An element with no closing tag is not touched, and
    text without a secret-named field comes back unchanged. The YAML read
    uses the same rules as the key-name walk: a bare `community` in an SNMP
    place, and the `value` of a secret-named pair also when it is a list
    or a map. A hidden value becomes `key: "[REDACTED:param_name]"` on one
    line and keeps its anchor, so the text still reads as YAML. An alias
    of an anchor inside a hidden value also becomes the marker. An alias
    that a merge key uses (`<<: *name`, or each alias of a merge list
    `<<: [*name]`) becomes an empty map `{}` when it names a hidden value
    or a value inside one. A map an alias names in an SNMP place is
    checked with the SNMP rule there. A text nested deeper than the
    levels the pass reads, too deep to parse, or with a character the
    reader cannot encode (a lone surrogate), is hidden whole when it
    may hold a secret name. The dispatcher builds this view in a
    worker thread, like the redaction pass of a script, so a large text
    value does not hold up other requests. The audit copy
    then holds a fingerprint of the whole text. The
    reducer runs on this view, so the rows stored behind a result handle
    and its sample rows are clean too. The approval card of a waiting call
    runs the same text step, and a waiting call whose text param this step
    changes keeps its params only in the encrypted one-time store
    (`docs/codebase/approvals.md`).
- **Plain fields** (`register_plain_fields(op_id, names)`, exported by
  `meho_backplane.operations`). Some names look like a secret but hold
  none: `password_expires_at` is a date, `secret_id_ttl` a number of
  seconds, `image_pull_secrets` a list of names, the `token` entry of
  `rke2.posture.show` the mode and owner of the token file. A connector
  module declares them at import time, like a preview builder, and a
  connector package's registrar does the same. The default view keeps a
  declared field with its whole value, at every depth of the answer. A
  field that is not declared stays hidden, so a forgotten declaration never
  shows a secret.
  Declared in this repo today: the Active Directory password and domain
  operations, the Windows local user list (`winsrv.localuser.list`),
  `vault.auth.approle.read` (the SecretID settings), `k8s.pod.info`,
  `k8s.deployment.info` and `rke2.posture.show`. Connector packages
  outside this repo declare their own fields through the same registrar. A generic (ingested)
  operation cannot declare fields: a plain field with a secret-shaped name
  in its answer stays hidden.
- **`reveal_secret: true`.** `dispatch()` strips this reserved control
  flag **before** hashing / schema validation / handler forwarding (the op
  schemas are `additionalProperties: false`). With the flag, a call from
  a value page of the web console gets the redacted answer with the hidden
  fields put back as the connector returned them (`reveal_hidden_values`:
  every field the default view hides, so a PEM private key comes back
  whole; the redaction of the other fields stays). It works on every
  operation. One function decides: `reveal_console_only.may_return_secret_values`.
  It says yes only when the call carries the keyword argument
  `console_value_page=True`, comes through a signed-in console session
  (`Operator.web_session`), from a person, and no agent acts for that
  person. Only the three value pages set the argument: the Operations page,
  the Vault page and the value page of an approved request. The Operations
  page sets it also on its preview of such a call
  (`preview_operation`), which returns no value. The dispatcher
  asks the function in two places: before the policy gate, where a refused
  call stops, and in `_secret_view`, the one place that picks the
  `"revealed"` view. Every other call with the flag (a person's token, an
  agent, a hosted agent run, a service login, a step of a multi-step
  operation, a runbook step) is refused before the policy gate:
  `status="denied"`, a synchronous `POLICY_DECISION` audit row, and no
  value. It makes no approval request. An agent and a hosted agent run get
  the agent refusal of release v0.49.0, word for word: the reason code
  `agent_reveal_refused` and its text. A person's token and a service
  login get the reason code `reveal_console_only` and one fixed sentence
  with the address of the console. That text names no operation, target
  or tenant, has no link, and gets no team knowledge block. Every refusal
  of a call with the flag leaves only after its audit row is saved, for
  every kind of caller: an agent, a hosted agent run, a person's token
  and a service login. When the row cannot be saved, the caller gets
  `audit_commit_failed` with `execution_outcome: "not_started"` and
  `retry: true`, and not the refusal. A re-run of a
  failed approved request (`POST /api/v1/approvals/{id}/rerun`) whose
  params send the flag is refused the same way, before the claim, and
  nothing runs. A call that is rate-limited, or has wrong params, gets that
  answer first. A call from a value page keeps the verdict of the gate.
  A preview of a call with the flag (`preview_operation`) gives the answer
  of the call: it runs the call's checks before the policy gate with the
  call's own function, so it gets the same refusal with the same reason
  code and text, at the same place in the order of checks. It writes no
  audit row
  ([dispatch-request-preview.md](dispatch-request-preview.md), "A preview
  with `reveal_secret`").
  On a credential read that hides its values by
  default (`vault.kv.read`) the flag also raises the call to at least
  `caution` with approval (`operations/credential_read.py`), so a
  person's reveal waits for approval too. The people's call
  sites are the three console value pages (`ui/routes/operations/routes.py`,
  `ui/routes/vault/routes.py`, `ui/routes/secret_values/routes.py`).
  A call that waits for approval keeps the choice: `create_pending_request`
  stores it in its own column, `approval_request.reveal_secret` (migration
  `0131`), not with the params and not in the encrypted payload of a
  credential write, and outside `params_hash`, so the retry check and the
  approve surfaces compare the call without it. `resume_dispatch_after_approval`
  reads the choice from the row, takes a flag sent again with the params
  off before the hash and preview checks
  (`_secret_values.split_reveal_secret`), and puts the stored choice on the
  params of the approved run, which answers with the values and stamps the
  choice on its audit row. For every such request, a read or an operation
  that creates a credential, the approve runs nothing: the operation runs
  once, when the person who asked fetches the value, the stored run result
  has no value, and "run again" refuses it
  ([approvals.md](approvals.md#an-approved-secret-reveal-runs-when-the-person-who-asked-fetches-it)).
- **The texts about `reveal_secret`.** The rule is one sentence with one
  home in the code, `reveal_console_only.REVEAL_RULE_TEXT`: "MEHO shows
  secret values only in the web console, to a signed-in person." Every
  text that talks about the flag is built from it and promises no value:
  - the refusal of a person's token and a service login
    (`REVEAL_CONSOLE_ONLY_TEXT`: the sentence, "Nothing ran." and the
    address of the console);
  - the `params` text of `call_operation` and the approval step of the
    call flow guide (`REVEAL_FLAG_TEXT`: "A call with `reveal_secret: true`
    is refused and does not run." and the sentence);
  - the description of `vault.kv.read` (`REVEAL_OUTSIDE_CONSOLE_TEXT`: "A
    call with `reveal_secret: true` outside the web console is refused: it
    does not run and returns no value." and the sentence). The Operations
    page of the web console shows this description too, so it also says
    that a signed-in person can ask there, and that after the request is
    approved, the person who asked presses "Show value" on the value page
    and sees the values once. It names no second person: the approve rule
    gives the same answer for a person's own request, so a person whose
    role may approve the level can approve their own request. Another
    person who approved cannot see the values: the value
    page answers 404 to anyone but the person who asked. The other texts
    of the operation say that the values are hidden by default;
  - the short `params` text of `call_operation` under
    `MCP_SHORT_TOOL_TEXTS` (`REVEAL_FLAG_SHORT_TEXT`, a shorter form,
    because that text has a size limit);
  - the answer to a call with the flag and `async: true`
    (`_secret_values.REVEAL_NOT_IN_BACKGROUND`);
  - the text of `POST /api/v1/operations/call` in the OpenAPI file. It is
    built from the constant: the part of the call route is added to its
    docstring (`_with_reveal_text` in `api/v1/operations.py`). It names
    both answers of a refused call to an operation that takes the flag:
    `denied`, and `error` with `audit_commit_failed` and `retry: true`
    when MEHO cannot save the audit record of the refusal. No REST
    route fetches an approved value. The refusal of `run_approved_request`
    on a request stored with `reveal_secret` comes before the check of
    the status and of the approval, so its text does not say whether the
    request is approved, or whether the approval was used or is too old:
    it says "this call used up nothing" and the sentence. It names the
    value page and says that the page shows the state of the request. It
    says that the person who asked presses "Show value" in the web
    console if the page shows it, and that the page then says whether
    the value can still be seen. The page of a request that is not
    approved has no "Show value". The value page shows the button of an
    approved request also after the time limit; only a press gives the
    answer;
  - the note of a run approval that lists `vault.kv.read`
    (`operations/run_approval_notes.py`).

  The forms say "refused" and "does not run", and nothing about reading,
  so they are true for every operation, also for one that changes
  something. The texts of an approved request (the answer to the approver,
  the refusal of `run_approved_request` and the text of
  `meho_approvals_get`) say the sentence and name only the value page of
  the web console, and the button on it: the operation runs when the
  person who asked presses "Show value" there, not when the page is opened
  (`approved_reveal.SHOW_VALUE_STEP`). The status read on MCP of such a
  request is refused with the refusal text above. The final confirmation
  of the approval window in the web console uses the same words as its
  banner: approving runs nothing. The text an agent gets for a
  refused call stays the one of release v0.49.0.
  `tests/cross/test_reveal_secret_texts.py` reads every text in the source
  outside the console pages, every tool text under each mix of the three
  switches that change it, and every text of the published API
  description (`cli/api/openapi.json`). It fails when a text says that a
  value is returned, shown, seen, read or fetched outside the web
  console, also when the sentence names the web console next to the
  command line, REST or MCP. A "no" word takes back such a promise only
  when it is about the giving itself ("returns no value", "is never
  shown"). A "no" word that widens the promise does not ("not only to
  admins but also to operators", "not just", "no less than"). It also fails when the sentence is written a
  second time: in a text or a docstring of the source, or in a published
  text that is not the one the route has now. And it fails when a text
  names another person than the one who asked at "Show value", or when
  one of these refusals says that the approval is still usable.
- **Whole-path test.** `tests/integration/test_secret_value_whole_path_pg.py`
  proves the rule through the running backplane. It starts the app under
  uvicorn, a dev Vault and PostgreSQL, and puts one made-up value into
  Vault. It sends real requests with signed logins: `vault.kv.read` over
  REST and MCP by a person, an agent and a service login, with and without
  `reveal_secret`; `meho operation call` with the CLI built from the
  checkout; the removed REST fetch route; and the console value page with
  an old and a fresh second sign-in, and from a person of a second tenant.
  After each test the value must be in no answer body or header, no CLI
  output, no log line and no row of any table. Only the one value page
  answer of the person who asked may hold it.
- **Audit stamp.** `reveal_secret_var` (bound with the same token/finally
  discipline as `policy_decision_var`) lands as `payload['reveal_secret']`
  on the audit row of every secret read (`True` = values asked for,
  `False` = default view) and on the row of any other operation when the
  values were asked for (`True`). Every other dispatch leaves it `None`,
  so the key is absent. A short row (stored when the database refuses the
  full row, [audit_query.md](audit_query.md#text-the-table-cannot-store-and-the-short-row-6452))
  keeps `reveal_secret` too. Find such rows with
  `meho audit query --full-row-lost`.
- **Fail closed.** The success-path audit row is required
  (`require_audit=True`): when no row commits, the caller gets
  `audit_commit_failed` and no value, also for a reveal. A short row
  counts as a committed row: the call then returns its answer, also the
  hidden values of a reveal, and the short row holds the reveal choice but
  not the answer.
  A short row has a small `error` object that MEHO builds itself. It holds
  only `error_code` and, for a call that waits for approval or was refused,
  `approval_request_id` (a UUID). It never holds an error text, so no text of
  the target reaches it (`operations/audit_row_safe.py:236-252`; the full
  list is in [audit_query.md](audit_query.md#text-the-table-cannot-store-and-the-short-row-6452)).
- **Stored audit copy** (`fingerprint_hidden_values`). For **every** op,
  the dispatcher walks the raw answer and the default view side by side.
  Each leaf or subtree that the view hides (Tier-1 redaction, the name
  scrub, or the value hiding above) is stored in `raw_payload` as
  `[FINGERPRINT:hmac-sha256:<hex>]`: HMAC-SHA256 under the server key of
  the audit params hash (`_validate.compute_audit_digest_hash`) over the
  value's canonical JSON. Equal values give equal fingerprints inside one
  install, so an auditor can tell that two rows held the same value
  without seeing it. This holds also when a person revealed the value. For
  a multi-step error envelope the error cleanup (`redact_error_payload`,
  pinned default policy) runs before the comparison, so a value that only
  the cleanup hides, for example a bearer token under a shadow-mode
  policy, is fingerprinted too; when the cleanup fails, the stored copy is
  one fingerprint of the whole envelope. Rows written before this change
  are not rewritten; they age off with the 90-day `raw_payload` retention.
- **Caller-only fields** (`register_caller_only_fields(op_id, names)` in
  `operations/_secret_values.py`). A top-level answer field the caller
  needs but no stored copy may keep. The caller gets it as is. The audit
  row's `raw_payload` and the stored answer of a background run
  (`operation_run.result`, written by `operation_run.succeed_run`) and the
  saved events of a hosted agent run (`session_store/hosted_runs.py`)
  hold the fixed mark `[NOT_STORED:caller_only]` in its place
  (`without_caller_only_fields`). The policy replay treats the mark like a
  fingerprint (`fingerprinted_paths`). Declared for `handoff_token` of
  `secret.handoff.export` ([connectors-secret-broker.md](connectors-secret-broker.md)).
- **Credential mints.** An op that makes a new credential
  (`classify_op(op_id) == "credential_mint"`, for example
  `vault.auth.approle.generate_secret_id` or `harbor.robot.create`): a
  built-in op of this class stores the new secret and answers with the
  place. Its answer
  goes through the same default view as every other answer, so a
  secret-named field is hidden from the caller too. A `reveal_secret: true`
  does not change that view for such an op. In addition,
  `dispatcher._apply_redaction_middleware` runs the key-name walk over
  `redaction.raw`, so the audit `raw_payload` keeps only the other fields
  (`[REDACTED:param_name]` in place of the secret).

`secret.move` remains the recommended no-transit path for piping a
credential onward; `vault.kv.versions` is the metadata-only browse.

### Audit columns

Migration `0030` adds two nullable JSON columns to `audit_log`
(`raw_payload`, `redaction_manifest`); the resolved policy id is
mirrored into the existing `payload` JSON column as
`payload['redaction_policy_id']` so the broadcast event
(serialising `payload`, not the dedicated columns) carries policy
attribution. Pre-G11.4 audit rows leave both columns NULL.

Why two new columns rather than one `audit_log.payload` extension:

- `raw_payload` is potentially **large** (a connector list response
  can be megabytes); keeping it in a dedicated column lets the
  audit-query surface skip it on list endpoints without parsing
  JSON to find the field. The list reads do skip it (#6818): the
  audit list (`query_audit`, used by REST, CLI, MCP and the console)
  and the recent-operations lists of the topology drawer and the
  target page load every column except `raw_payload`
  (`defer(AuditLog.raw_payload, raiseload=True)`, so a read of it on
  such a row fails instead of running one more query). The row still
  keeps the whole raw answer; the policy replay reads it with its own
  query.
- `redaction_manifest` is **structured** (a list of dicts with a
  fixed schema); a future GIN index on the JSONB column (e.g.
  "find every audit row where the `kubeconfig` rule fired in the
  last 30 days") can be added without a column rewrite. The
  `payload` column already hosts heterogeneous handler-bound
  extras, so adding indexable redaction fields there would be a
  query-plan headache later.

Error-path audit rows (handler raised before producing a response)
have no raw payload to redact and leave both columns NULL — the
existing `result_status='error'` shape already records the
exception class / message in `payload`. Reducer-failure rows do
keep the redaction artefacts: the middleware ran successfully
before the reducer crashed, so the raw + manifest are still
recovery-grade evidence.

## Shadow / detection-only mode (#1073)

A policy can declare `mode: shadow` at the top level. The engine
still walks every payload and emits the full manifest (so an
operator can watch detection counts in audit + dashboards), but
returns the **input payload unmodified** as `redacted`. This is
the safe-rollout primitive for a new rule:

```yaml
id: new-rule-rollout
version: 1
mode: shadow   # detection only -- do not yet rewrite payloads
rules:
  - name: detect-new-shape
    pattern: api_key
    action: redact
    reason: "monitoring new credential format; not enforcing yet"
```

Once the operator confirms the manifest counts are sane (no
over-detection on production traffic), the same YAML is
re-published with `mode: enforce` (or with the `mode:` line
removed -- enforce is the default) and the rule starts mutating
payloads.

Implementation contract (load-bearing):

- **Policy-level, not call-level.** The flag travels with the
  policy YAML; there is no `mode=` argument threaded through the
  middleware, the resolver, or `redact()`. A future "monitor"
  mode would extend the `RedactionMode` `Literal` union with the
  same architectural shape.
- **Detection identical to enforce.** A `shadow` policy and the
  same-rules `enforce` policy produce **identical manifests**
  (`rule`, `pattern`, `action`, `count`, `path`); only
  `redacted` differs. The rules run on a working copy as in enforce
  mode, each on the output of the earlier ones, and the engine then
  returns the input. So the manifest names the same rows as enforce
  mode, also when an earlier rule changes the text a later rule reads.
  The C1-d round-trip fixture suite uses this invariant to prove the
  mode flag is wired correctly.
- **No middleware re-plumbing.** `apply_connector_boundary_redaction`
  reads the policy's mode via the engine; the dispatcher,
  audit-write path, and broadcast path are unchanged.

## Round-trip CI gate (#1073)

The redaction policy round-trips (capture raw → re-run policy →
diff against the agent's view is empty) are enforced by the
fixture suite at `backend/tests/redaction_fixtures/` and the
harness at `backend/tests/test_redaction_roundtrip_fixtures.py`.

Each fixture is a sub-directory:

```
backend/tests/redaction_fixtures/<fixture-name>/
  policy.yaml          # required: policy under test
  raw.json             # required: captured raw payload
  expected.json        # required: expected redacted view (or raw, in shadow mode)
  manifest.json        # optional: expected manifest projection
  labels.json          # optional: { connector_id, tenant, op }
```

The harness runs the engine for every fixture and asserts the
output equals `expected.json` -- both senses, in one `==`:

- **Leak / under-redaction:** raw secret survives into the
  engine's output but `expected.json` shows it redacted →
  equality fails → CI red.
- **Over-redaction:** engine touches a value `expected.json`
  shows untouched → equality fails → CI red.

Both failure modes are equally load-bearing per Initiative #805's
DoD: under-redaction is the safety failure (the parent goal #800
hinges on it); over-redaction is the usability failure (operators
stop trusting the system when their summaries blank out).

**Meta-tests:**
`backend/tests/test_redaction_roundtrip_meta.py` proves the gate
*would* fail if either failure mode is injected. The file
constructs in-memory fixture pairs with tampered `expected`
payloads (one for leak, one for over-redaction) and asserts the
comparator fires `AssertionError`. The meta-tests exist because
"the gate caught nothing this PR" looks the same on the CI dashboard
as "the gate is broken" -- the meta-tests rule out the second case.

**Where the gate runs.** The harness is a standard pytest file
under `backend/tests/`, so it is picked up by the required unit
sweep in `.github/workflows/ci.yml` — since #3251 the
`python-unit-shard` matrix (whichever shard its file lands
in), reported through the `python-unit-lane` fan-in that carries
the branch-protection required context. That check is in the
required-status-checks set, so a round-trip mismatch blocks merge
by configuration -- no new workflow step needed. Adding new fixture pairs only requires
dropping them into the fixtures directory; the harness
auto-discovers them.

**Adding a fixture.** See
`backend/tests/redaction_fixtures/README.md` for the per-fixture
layout and the dummy-secret-shape convention (replace real
secrets with regex-equivalent fakes).

## Tier-2: Microsoft Presidio free-text NER (#1072)

Tier-1 catches structured leaks (credentials, kubeconfig, IP-shaped
identifiers) but cannot reach prose: a connector's `error.message`
or `result.description` field is a free-text leaf that hides PII the
regex catalogue does not target. Tier-2 is the **opt-in NER pass**
that closes that gap.

### Capability-flagged contract

A `RedactionPolicy` with no `tier2` block (or `tier2: []`) **never
loads Presidio at runtime**. The middleware's predicate
`policy_uses_tier2(policy)` is the cheap boolean check on the hot
path; only policies that opt in pay the spaCy model load + per-leaf
NER inference cost.

This is the load-bearing guarantee tested by
`tests/test_redaction_presidio.py::test_tier1_only_policy_never_imports_presidio`
(meta-path-blocked presidio import + Tier-1 policy run → middleware
returns the redacted payload without raising and `sys.modules`
contains no `presidio_*` entries).

### Policy shape

```yaml
id: my-policy
version: 1
rules:
  - name: strip-bearer
    pattern: bearer_token
    action: redact
    reason: tier1
tier2:
  - name: scrub-error-messages
    fields:
      - error.message            # one specific path
      - items.*.description      # any items[*].description leaf
      - "**.notes"               # ``notes`` at any depth
    entities:                    # default: [PERSON, IP_ADDRESS, URL]
      - PERSON
      - IP_ADDRESS
      - URL
    action: redact               # ``mask`` and ``hash`` also supported
    threshold: 0.5               # Presidio confidence floor in [0, 1]
    language: en                 # spaCy / Presidio language code
    scope:                       # same predicate shape as Tier-1
      connector_id: github
    reason: "free-text NER over user-facing error / description"
```

`fields` is the load-bearing operator decision: which payload paths
are free-text. `entities` is the Presidio recogniser set; the schema
validates against the catalogue (`PRESIDIO_SUPPORTED_ENTITIES` in
`policy.py`) so a typo like `PERSON_NAME` fails policy load with the
known-set in the error.

### Path-glob matcher

The matcher (`glob_to_regex` in `redaction/path_glob.py`, used through
`path_matches`) supports two
metacharacters:

| Glob | Meaning |
| --- | --- |
| `*` | Exactly one path segment. `items.*.message` matches `items.0.message` but not `items.0.nested.message`. |
| `**` | Any depth, including zero segments. `**.error.message` matches `error.message` and `a.b.error.message`. |

Everything else (literal segment text, dots) is matched verbatim.
The compiled regex is cached per-glob (`functools.lru_cache(256)`) so
the same glob amortises across calls.

### Engine lifecycle

`presidio.py` exposes `get_engines(language="en")` which returns a
frozen `Tier2EnginePair(analyzer, anonymizer)`. The first call per
language:

1. Imports `presidio_analyzer`, `presidio_analyzer.nlp_engine`, and
   `presidio_anonymizer`. The imports are inside the function body
   so a Tier-1-only policy never triggers them.
2. Constructs an `NlpEngineProvider` configured with the resolved
   spaCy model (default `en_core_web_lg`; `MEHO_REDACTION_SPACY_MODEL`
   env var overrides — typically set to `en_core_web_sm` in CI's
   unit lane and dev sandboxes).
3. Constructs `AnalyzerEngine(nlp_engine=..., supported_languages=[language])`
   and `AnonymizerEngine()`. Both are cached behind a lock; the
   `_engines` dict survives the process lifetime.

Failures during step 1–3 raise `Tier2NotAvailableError` (with the
chained cause), which the middleware catches and converts to a
structured `connector_error` `OperationResult` — the dispatcher's
never-raises contract holds even when Presidio is misconfigured.

### Manifest contract

Tier-2 emits the same `RedactionManifestEntry` shape as Tier-1, with
two distinguishing fields:

| Field | Tier-1 example | Tier-2 example |
| --- | --- | --- |
| `rule` | `strip-bearer-token` | `scrub-error-messages` |
| `pattern` | `bearer_token` | `presidio:PERSON` |
| `action` | `redact` | `redact` |
| `count` | 1 | 1 |
| `span` | (12, 48) | (8, 22) |
| `reason` | RFC 7235 secret | free-text NER |
| `path` | `headers.authorization` | `error.message` |

The `presidio:` prefix on `pattern` lets audit consumers bin Tier-1
vs Tier-2 firings without re-reading rule definitions. Multiple
Presidio matches in the same leaf collapse into one manifest entry
per `(rule, entity_type)` pair (matching Tier-1's per-leaf-per-rule
collapsing rule); `count` tracks how many matches the rule resolved.

### spaCy model provisioning

Presidio's English `AnalyzerEngine` is backed by a spaCy NER model.
The Presidio documentation recommends `en_core_web_lg` (~560 MB) for
production NER quality.

| Lane | Model | Footprint | Provisioned by |
| --- | --- | --- | --- |
| Production Docker image | `en_core_web_lg` | ~560 MB | Dockerfile bake (follow-on; today the image build inherits whatever the deploy pipeline installs) |
| CI unit lane | `en_core_web_sm` | ~12 MB | `python -m spacy download en_core_web_sm` step in `ci.yml` |
| Local dev | either | varies | `uv run python -m spacy download <model>` |

The model name is a **deployment concern, not a policy concern** —
operator-authored YAML stays portable across lanes. The
`MEHO_REDACTION_SPACY_MODEL` env var (read by `_resolved_spacy_model`)
pins the engine; CI sets it to `en_core_web_sm` for the unit lane and
the production image leaves it unset so the adapter picks the
documented default.

The tests in `test_redaction_presidio.py` and the Tier-2 path in
`test_redaction_middleware.py` are gated by
`spacy.util.is_package(...)` checks that accept either model — so
the suite stays green on every lane that has at least one model
provisioned.

## Dependencies

- **PyYAML** (`yaml.safe_load`) — already a transitive dep; matches
  the precedent set by `operations/ingest/catalog.py`.
- **Pydantic v2** — already pinned in `backend/pyproject.toml`.
- **Python stdlib** — `re`, `hashlib` (flight recorder XML digest),
  `importlib.resources`, `collections.abc`, `threading` (resolver lock).
  The `hash` action's keyed fingerprint comes from
  `operations/_validate.py` (`hmac`), imported inside the function
  because the operations package reaches the engine through the
  broadcast events.
- **presidio-analyzer 2.2.364** + **presidio-anonymizer 2.2.362**
  (#1072) — the Tier-2 NER adapter. Imports are lazy so Tier-1-only
  deployments incur zero NER cost at runtime. The transitive
  dependency closure includes spaCy 3.x and supporting libraries;
  the installed wheel set lands at ~80 MB.
- **spaCy NER model** — `en_core_web_lg` (Presidio default) or
  `en_core_web_sm` (CI / sandbox lane). Not a Python dependency in
  `pyproject.toml`; provisioned out-of-band via
  `python -m spacy download <model>`.

No new runtime dependencies were added by Task #1070, #1071, or #1073.

## Compare with main

A pull request that changes how MEHO hides secrets is compared with the
base branch on a fixed set of made-up inputs. The author sees a fault
before a reviewer reads the pull request.

- **The inputs.** `backend/tests/redaction_compare/inputs.py` builds about
  1,500 texts and structures from forms (`password=`, `--password`, a URL
  with a login, JSON, YAML, XML, a command line, a shell script, a nested
  result), value styles (plain, quoted, with a space, empty) and
  containers. A fixed seed makes the same inputs on every run. Each
  planted part has an id: `s...` is a secret value, `p...` is a plain word
  that must stay visible.
- **The steps.** `redact` with the default policy, `scrub_content`,
  `scrub_broadcast_params`, `redact_error_payload`, the default view of an
  answer, `hide_command_text` and `hide_shell_script`
  (`backend/tests/redaction_compare/answers.py`).
- **The snapshot.** `backend/tests/snapshots/redaction_compare.jsonl` has
  one line for each input, sorted by id: the input id and one sha256
  checksum (`sum`) over the full answers of all steps the input runs on.
  It holds no lists of hidden and shown parts.
  `backend/tests/test_redaction_compare_snapshot.py` fails on any change of
  any answer, also when a step only starts or stops hiding a value, and
  names the inputs that changed, are missing or are new. The same file
  checks three properties on main: a text with no secret comes back
  unchanged, hiding twice gives the answer of hiding once, and the time
  grows in a straight line with the size. Each timed run gets its own copy
  of the input.
  The snapshot test file takes about 12 seconds of its own time, and
  `test_redaction_compare_judge.py` about 3 seconds (measured on 12 cores).
  Both are under 30 seconds in a unit shard. The first test of any shard
  also pays a one-time session setup of about 33 seconds (it imports every
  connector); that time belongs to the shard, not to these files.
- **Write the snapshot again.** From `backend/`:
  `uv run python ../scripts/ci/redaction_compare.py --write`. Commit the file.
- **The records.** `redaction_compare.py --records FILE`, run from a
  `backend/` folder, writes one record for each input and step: the parts
  the step hides, the parts it shows, a hash of the whole answer (`sha`),
  and a hash of the answer without its planted parts (`rest`). For `rest`,
  each planted part (secret or plain) and each hiding marker becomes one
  `<hidden>` token. A plain part counts as shown only where it stands
  outside a hiding marker. So `--[REDACTED:password]` in place of
  `--password <value>` hides the label `password` too, and the job sees it
  as a plain part now hidden. `--password [REDACTED:password]` hides only
  the value. A test checks that each planted part, labels too, stands in
  its input with the same spelling. The records are never committed.
- **The CI job** "Secret hiding compared with the base branch" makes a
  second checkout of the base commit and builds the base records there,
  with the base's own code and input set. It builds the pull request
  records in a container with no mounted folder: the files go in on stdin
  and the records come out on stdout. The input holds `backend/tests/`
  from the base commit and every other file of `backend/` from the pull
  request (so its `backend/src/` is the code that is compared). The
  pull request's code can write only its own records. Both files stay in
  the job's temporary folder. Then it runs
  the rule of `scripts/ci/redaction_compare.py --judge` on the two record
  files. It fails when a part that the base hides is now shown, when a
  plain part that the base shows is now hidden, when the answer changed in
  another way, or when an input of the base is missing from the pull request's
  records. A secret part that the base showed and the pull request hides
  passes: that is the purpose of a fix. When a part is hidden or shown,
  the job still compares `rest`, so another change of the same answer
  (lost quotes, a dropped field) fails as `text`, next to the part
  difference. An approved entry for the part does not cover it: the other
  change needs its own `text` entry.
- **A wanted difference.** List it in
  `backend/tests/snapshots/redaction_compare_approved.yaml`: the input id,
  the step, the part id (or `text`, or `removed` for a dropped input) and
  a one-line reason. Only the entries that the pull request adds count:
  the job reads the base branch's approved file with `git show` too (no
  file counts as empty). A new entry that matches no difference fails the
  job. An entry that is already in the base's file approves nothing and
  never fails the job, so it can stay after the merge. To approve the same
  input, step and part again, add a new entry (for example with a new
  reason).
- **The rules come from the base branch.** The job reads the rule script
  and the base's approved file of the base commit with `git show` and runs
  the judge with `python3 -I`. The job definition itself is the pull
  request's `ci.yml`. The job also lists, with `git diff --name-only --no-renames -z`, each
  file that the pull request changes under `backend/tests/redaction_compare/`
  (the input set and the code that reads the answers) and the file
  `backend/tests/__init__.py` (it runs when the package is imported), and
  passes the list with `--changed`. A moved file gives its old and its new
  path. The judge reads the list as bytes and spells each path so that two
  different paths never get the same spelling: a printable letter other than a space, a
  quote or a backslash stays as it is (also a letter outside ASCII), a
  backslash becomes `\\`, a byte that is not UTF-8 becomes `\xNN`, and any
  other letter becomes `\uNNNN` (for example a line break is `\u000a`). The
  job runs for any change in that folder, a `.md` file too. Each listed
  file is a difference and needs its own reviewed entry: an approved entry
  with `id: compare-package`, the path as the judge spells it as `path`,
  and `part: changed`.
  The approved file is the one that the pull request commits: it is the
  open list that a reviewer reads. The job reads it, the base's approved
  file and the rule script from git before any code of the pull request
  runs. The job passes with "no compare on the base branch yet" only when
  a git lookup of the base tree succeeds and finds no rule script. When
  the lookup fails, or the base has the script, any failed step fails the
  job: the lookup, the second checkout, either environment sync, either
  record build, or the judge.
- **The job log shows no names and no numbers, on purpose.** The log of
  a public repo is public, so the judge prints only its summary by
  default: no input id, no step, no part id and no number, only one
  closing line, either "no difference is left that
  is not approved" or "differences are left that are not approved". A
  stale approved entry is still printed, because it is in the committed
  approved file already. The exit code is the same with or without
  `--full-list`. The judge refuses `--full-list` with one fixed message
  when the variable `GITHUB_ACTIONS` is `true` (GitHub sets it on every
  Actions runner, also on our own runner pool), and its option parser takes
  only full option names. The job still passes `--summary-only`, which the
  judge accepts and which changes nothing, because the job runs the judge
  of the base commit. The test `test_ci_redaction_compare_summary_only.py`
  checks the workflow text as a second guard. The error output of both
  record builds goes to a file in the job's temporary folder that the job
  never prints. When a record build fails, the job prints one fixed line
  that says so and points to the local run below, and the job fails.
- **See the differences locally.** With `--full-list` the judge
  prints each difference that is not approved (input id, step, kind) and
  the counts. From the repo root, with the pull request branch checked out
  and its changes committed, run the block below. It compares the same two
  trees as CI: it fetches `main` and stops when the branch does not hold
  the newest `origin/main`, so merge it first. Like CI, it passes the
  changed files of the compare package with `--changed` only when the
  judge of `main` knows that option, so a change there needs its approved
  entry here too. It passes `--full-list` only when the judge of `main`
  knows that option. Like the job, it builds the pull request records from
  `backend/tests/` of `origin/main` and every other file of `backend/` from
  the branch. Like the job, it stops when `backend` or `backend/tests` of
  the branch is a link and not a folder. It works in a new private folder from `mktemp -d`,
  stops when a step fails (also either record build), and removes the
  folder and the second checkout when it ends, so no record file is left
  behind or read again by a later run.

  ```bash
  (
    set -euo pipefail
    git fetch -q origin main
    if ! git merge-base --is-ancestor origin/main HEAD; then
      echo "merge origin/main into this branch first, so the compare uses the trees of CI" >&2
      exit 1
    fi
    tmp="$(mktemp -d)"
    trap 'git worktree remove --force "$tmp/base" 2>/dev/null || true; rm -rf "$tmp"' EXIT
    git worktree add --detach "$tmp/base" origin/main
    rules="$tmp/base/scripts/ci/redaction_compare.py"
    (cd "$tmp/base/backend" && uv sync --frozen \
      && uv run python "$rules" --records "$tmp/base.jsonl")
    mkdir "$tmp/head"
    git archive HEAD backend | tar -x -C "$tmp/head"
    if [ -L "$tmp/head/backend" ] || [ ! -d "$tmp/head/backend" ] || [ -L "$tmp/head/backend/tests" ]; then
      echo "backend or backend/tests of this branch is a link, not a folder: the compare stops" >&2
      exit 1
    fi
    rm -rf "$tmp/head/backend/tests"
    git archive origin/main backend/tests | tar -x -C "$tmp/head"
    (cd "$tmp/head/backend" && uv sync --frozen \
      && uv run python "$rules" --records "$tmp/head.jsonl")
    git show origin/main:backend/tests/snapshots/redaction_compare_approved.yaml \
      > "$tmp/base-approved.yaml"
    changed_args=()
    if grep -q -e '--changed' "$rules"; then
      git diff --name-only --no-renames -z origin/main HEAD -- backend/tests/__init__.py backend/tests/redaction_compare > "$tmp/changed.txt"
      changed_args=(--changed "$tmp/changed.txt")
    fi
    full_args=()
    if grep -q -e '--full-list' "$rules"; then
      full_args=(--full-list)
    fi
    python3 -I "$rules" \
      --judge "$tmp/base.jsonl" "$tmp/head.jsonl" \
      ${changed_args[@]+"${changed_args[@]}"} \
      ${full_args[@]+"${full_args[@]}"} \
      --approved backend/tests/snapshots/redaction_compare_approved.yaml \
      --base-approved "$tmp/base-approved.yaml"
  )
  ```

## Known issues / future work

- **Wide patterns benefit from policy ordering.** The engine applies
  rules in policy order; a later rule sees the already-redacted
  output of earlier rules. Place narrow patterns (`api_key`,
  `bearer_token`) before wide ones (`fqdn`, `uuid`) in the YAML.
  `bind_key_secret` must come first: it needs the BIND comment between
  the `secret` keyword and the value to be whole, and `api_key` or a
  header rule can redact a credential inside that comment and take
  the closing `*/` with it. The packaged policies list it first and
  `test_redaction_patterns.py` checks that order (#4620 review).
- **Multiple matches collapse into one manifest entry per leaf.** The
  manifest tracks `count` and the span of the *first* match; if an
  audit consumer needs per-match spans, that is a Tier-1 extension
  worth filing after C1-b lands and we see real consumption patterns.
- **Manifest `span` is indexed against the per-rule input, not the
  true original leaf.** When two rules fire on the same leaf in one
  policy, the second rule sees the already-redacted output of the
  first; the span it records is an offset into *that* rewritten
  string, not the original. For a single-rule policy the span equals
  the offset in the true original. Replay consumers that need to
  reconstruct the substring `span` indexes into must re-apply earlier
  rules in policy order first. The diagnostic value of `span` is
  consequently bounded; `count`, `rule`, and `path` remain the
  load-bearing manifest fields.
- **No per-tenant policy authoring path yet.** The resolver supports
  per-(connector_id, tenant, op) registration via `register_policy`
  (#1071), but there is no DB-backed policy table or operator-facing
  UI for landing rules — production today runs on the packaged
  default-safe policy only. The per-tenant authoring UX is a
  follow-on; the registration shape exists so the middleware can be
  exercised in tests and so the policy id reaches the audit row
  ready for an operator-managed source.
- **Bytes payloads are passed through.** The JSONFlux reduce boundary
  produces JSON-shaped values, so the engine's contract excludes
  bytes; if a future connector emits binary payloads at the
  redaction boundary, this surface needs revisiting.

## Agent-invocation audit (C2-b, #1074)

The connector-boundary middleware (#1071) already writes
`raw_payload` + `redaction_manifest` + `redaction_policy_id` on every
dispatcher-written audit row. #1074 closes the agent-side of the audit
contract: dispatcher rows fired from inside an agent loop are keyed
by the run's id on `audit_log.agent_session_id`, and carry the run's
`model` / `provider` / `cost` snapshot in the JSON payload so a
consumer reading one row can attribute it without joining
`agent_run`.

The propagation hook is a pair of contextvars in
`operations/_audit.py`:

- `agent_session_id_var` — bound by the `AgentInvoker` around the
  loop. `write_audit_row` reads it through `resolve_agent_session_id()`
  into the real `audit_log.agent_session_id` column (already on the
  schema via migration `0014`, G8.2-T1 #1009). Inside an agent run the
  run id wins; outside one the helper falls back to the MCP session id
  of a direct MCP call (#4672), and to `None` for a chassis HTTP call
  with no session.
- `agent_run_audit_meta_var` — carries `AgentRunAuditMeta(model,
  provider, cost)`. `_build_audit_payload` in `operations/_audit.py` writes
  the three fields into the audit row's JSON payload under
  `agent_model` / `agent_provider` / `agent_cost`. Decimal costs are
  string-coerced (mirrors the `audit_log.duration_ms`
  `Decimal(str(...))` convention) so JSON encoding stays
  encoder-safe.

The contextvars are bound by `AgentInvoker._run_loop_to_completion`
(background task) and `AgentInvoker.stream_events` (inline SSE
coroutine). `asyncio.create_task` snapshots the contextvars, so the
background task inherits the binds for its whole life; every
per-tool-call audit row the loop produces shares the same session id
+ meta. The same shape mirrors the MCP wiring
(`meho_backplane.mcp.server._bind_mcp_session_id` /
`meho_backplane.mcp.audit`).

### Policy-replay sense

The second audit-replay sense (the first is G8.2-T3 #1011's
reconstruct-sense `replay_session`, which rebuilds *what the agent
saw* from the session lineage):

```text
audit_log row (raw_payload, redaction_manifest, payload.redaction_policy_id)
                    │
                    ▼
       replay_policy(audit_id, tenant_id, session)
                    │
                    ├──► find_policy_by_id(payload.redaction_policy_id)
                    │
                    ▼
       redact(raw_payload, policy, connector_id, tenant, op)
                    │
                    ▼
       diff(stored_manifest, replayed_manifest)
                    │
                    ▼
       PolicyReplayResult(status, missing, extra, replayed_redacted)
```

A value the redaction hid is stored as a fingerprint (see "Secret-named
fields in every answer, `reveal_secret` for people and service
principals"), so the replay cannot fire on it again. Recorded manifest entries
whose path holds a fingerprint (`_secret_values.fingerprinted_paths`) are
left out of the comparison.

Verdict statuses:

| Status | Meaning |
| --- | --- |
| `MATCH` | The replay re-produced the recorded manifest verbatim; the policy stays deterministic for this row's raw payload. |
| `DIVERGED` | The replay produced a different manifest; `missing` / `extra` carry the delta. This is the C1-d (#1073) regression signal. |
| `AUDIT_ROW_NOT_FOUND` | No tenant-scoped row for that id (cross-tenant id is structurally indistinguishable). |
| `REPLAY_NOT_APPLICABLE` | Row exists but has no `raw_payload` / `redaction_policy_id` (pre-#1071 row, or an error-path row). |
| `POLICY_NOT_FOUND` | Recorded policy id no longer resolvable -- the policy was retired, distinct from divergence. |

The implementation lives at
`backend/src/meho_backplane/audit_query/policy_replay.py` and the
policy-by-id lookup is `meho_backplane.redaction.resolver.find_policy_by_id`.

## Flight-recorder fail-closed redaction (F2)

Task [#3213](https://github.com/evoila/meho/issues/3213) implements **F2**
of the dispatch flight recorder decision
([`docs/decisions/dispatch-flight-recorder.md`](../decisions/dispatch-flight-recorder.md),
Initiative [#3207](https://github.com/evoila/meho/issues/3207)). It is a
**separate engine** from the connector-boundary redaction above, with a
different job. The connector-boundary engine masks *content* (credential
and infra-leak shapes) in a response before a caller or LLM sees it; the
flight-recorder engine decides what a per-dispatch *trace* may persist at
all, and it is **fail-closed on every axis**: where it cannot *prove* a
datum secret-free it drops the datum and flags the trace uncertain.

Why fail-closed is load-bearing: the operator override on F5 makes traces
readable by agents *"as long as there are no secrets in there."* That
condition is discharged only by this engine. A blocklist, a best-effort
scrub, or a "record and hope" posture would fail open the first time a
vendor invents a new auth header — so the engine never does any of those.

It is a **pure library**:
`backend/src/meho_backplane/redaction/flight_recorder/`. No capture wiring
(that is [#3214](https://github.com/evoila/meho/issues/3214)), no storage
(that is [#3212](https://github.com/evoila/meho/issues/3212)), no I/O, no
clocks, no global mutable state.

```text
   captured span (headers + bodies + op context)
                    │
                    ▼
   redact_span(...)  ──►  classify_body_exclusion(op_id)   [F2.3]
        │                        │ excluded? → body never recorded
        ├── redact_headers()     │ unplaceable? → uncertain
        │     allowlist [F2.1]   ▼
        ├── redact_body(paths)   per-connector body-path scrub [F2.2]
        │     + credential-shape net (reuses the Tier-1 engine)
        ▼
   SpanRedaction(request/response headers+bodies, uncertain, reasons)
        │  uncertain == True ⇒ caller degrades to operator-only (F5)
```

**F2.1 — header allowlist, not blocklist** (`headers.py`). Only the
enumerated `HEADER_ALLOWLIST` names survive; every other header is
stripped **unread** (the loop `continue`s on the name check before the
value is ever touched). The allowlist holds only headers whose values are
structurally non-secret — content metadata, protocol negotiation,
caching, correlation/rate-limit — and every credential/cookie/token/
signed-URL/client-identity header is absent by construction:

| Recorded (allowlisted) | Stripped unread (never allowlisted) |
| --- | --- |
| `content-type`, `content-length`, `content-encoding`, `content-language`, `content-range` | `authorization`, `proxy-authorization`, `www-authenticate`, `proxy-authenticate` |
| `accept*`, `connection`, `transfer-encoding`, `host`, `user-agent`, `server`, `via`, `allow` | `cookie`, `set-cookie` |
| `cache-control`, `date`, `age`, `expires`, `etag`, `vary`, `if-*`, `range`, `retry-after` | every `x-*-token`, `x-api-key`, `x-csrf-token`, `x-xsrf-token`, `x-vault-token`, `x-amz-security-token` |
| `x-request-id`, `x-correlation-id`, `traceparent`, `tracestate`, `x-ratelimit-*`, `audit-id` (Kubernetes request id), `warning` (RFC 7234; Kubernetes deprecation and admission notices) | `location`, `content-location`, `referer` (signed URLs / tokens) |
| `strict-transport-security`, `x-content-type-options`, `x-frame-options`, `referrer-policy`, `content-security-policy` | `forwarded`, `x-forwarded-*`, `x-real-ip` (client identity / PII) |

**Query strings** (`query.py`, #3841). The vendor-call seam drops the
query and the user part from a recorded URL (`_capture_util.py::safe_url`,
for a parsed URL and for a plain string). Every entry keeps the scheme,
host, port and path. The host and port are HTTPX's `netloc`, as sent: a
port that is not the scheme's default stays, and an IPv6 host keeps its
brackets. For an operation that sends a secret, the path stays
percent-encoded as it was sent, and each path segment that holds a value of
a parameter of the call is replaced by the mark `[redacted]`
(`mask_path_values`). For an ingested operation, the segments are the ones
where its path template puts a parameter (also a value with a `/`, or a
value inside a segment such as `{key}:rotate`); its fixed segments stay,
also when one equals a value of the call. The template matches in any
letter case, because a change follows a 307 or 308 to the same path in
another letter case. A typed handler that fills its path from a template
(`FilledPath`, made by Keycloak's `fill_path`) gives the same rule: the
segments it filled are masked, wherever in the request body the same value
stands, and its fixed segments stay. For a typed path without a template,
MEHO reads its path values by value: a segment is masked when, after
percent-decoding, it holds a value of the call as a word of its own, or a
value of eight characters or more anywhere. The compare ignores letter case
on both sides, also when the path is all in lower case after a followed
redirect. A value that the request body carries is not a path value there
(`request_body_values`, set by `_request_json`, `_post_json` and
`_send_traced`), so a fixed segment such as `proxy` in
`/v1/settings/proxy` stays when the proxy user name in the body is
`proxy`; a value under a secret key of the body (`is_secret_param_name`)
still counts. The trace address is the address MEHO asked for (the first request of
the call), also after a followed redirect, for the second send of a change
and for a request that ends in a network error. The path mask runs on that
address. A URL inside a recorded body
keeps its query; the credential-shape net hides its user part and its
secret query values (`url_secret`). A transport that needs the query on the span
(Kubernetes: `dryRun`, `fieldManager`) passes it to `redact_query(params,
safe_names)`. Every parameter name is kept. A value is kept only when its
name is on the caller's safe list, and it still gets the credential-shape
scrub. Every other value becomes `[redacted]` without being read. A query
shape the engine cannot walk records nothing and is uncertain.

As defense-in-depth the value of every *surviving* header is still run
through the credential-shape net (`_content.py`), so a `Bearer …` pasted
into a `user-agent` is scrubbed too. Residual assumption (accepted): an
*opaque, non-shaped* secret placed in a surviving free-text header
(`user-agent`, `server`, `via`) is not caught by the shape net — the
allowlist admits these header *names* on the basis that their values are
vendor-non-secret, the same structured-body caveat that applies to an
undeclared, non-shaped body leaf.

**F2.2 — per-connector body-path redaction** (`bodies.py`). A connector
declares dotted-path globs (`BodyPathRedactionConfig.paths`, glob grammar
reused verbatim from `redaction.path_glob`) that are scrubbed from both
request and response bodies; a glob landing on an interior node redacts
the **whole subtree**. Underneath, the same credential-shape net runs
over every surviving leaf, so a shaped secret at an *undeclared* nested
path is still caught. JSON is the only structurally-redactable shape:
a str/bytes body is parsed when the content-type is JSON or unknown;
anything else fails closed (see F2 uncertainty). An XML body (`text/xml`,
`application/xml`, `*+xml`, for example a vim25 SOAP answer) is never
recorded either, but it is not dropped bare: `_xml_digest.py` records a
digest in its place — `{"omitted": <marker>, "content_sha256": <hex>,
"fault_types": {<type name>: <count>}}` (#3708). The fault types come
from each vim `fault` element (`missingSet[].fault`, task errors) and each
`soapenv:Fault/detail` child; the `LocalizedMethodFault` wrapper is
skipped. Only type names are read, never fault text, and a name that is
not identifier-shaped is dropped. The parse uses `defusedxml` and streams,
so a body cut at the size cap still counts the faults before the cut. This
lets an operator see, for example, that every property of a host came back
in `missingSet` with `NoPermission`. One structural rule runs
without any per-connector config: every OVF property `value` is redacted —
those are OVF property inputs which commonly carry appliance credentials
under a vendor-specific `id` no key-name heuristic or shape net can
place — keeping the `id` / `key` and every non-secret field (network
mappings, name, placement) intact. The rule covers the three shapes vSphere
carries the values in: the `PropertyParams` block of the REST OVF deploy
(`additional_parameters[] {type: "PropertyParams", properties: [{id,
value}]}`), the `propertyMapping` list of the VI/JSON
`OvfManager.CreateImportSpec` call (`[{_typeName: "KeyValue", key, value}]`),
and every `VAppPropertyInfo` object (`value` and `defaultValue`) inside the
import spec that call answers and `ResourcePool.ImportVApp` sends back. The
trace stays certain, so an agent may read it.

A connector can also mask a body itself before the span is recorded.
`HttpConnector.trace_response_body(response)` returns the body the trace
records in place of the raw bytes, or `None` for the raw bytes (the
default). The shared engine still runs on what it returns. This is for a
vendor answer that carries a secret in a field the shape net cannot place
and the op family does not exclude: the HCX connector masks every
secret-named field (`password`, `vcPassword`, `token`, ...) of every
answer this way, so a stored pairing password never reaches the trace
(`docs/codebase/connectors-hcx.md`, in the private connectors repository). The Keycloak connector runs its
result scrubber (`redact_secret_fields`) on every recorded Admin REST
answer the same way (`docs/codebase/connectors-keycloak.md`). The Azure
connector masks key and password fields (`connectors/azure/trace_mask.py`),
the Entra and phpIPAM connectors mask their answers the same way, and the
Argo CD connector masks the free-form values of an Application source
(`connectors/argocd/trace_mask.py`). The hook
runs only while a trace is being captured.

**F2.3 — hard-excluded op families** (`families.py`). Some op families
carry secrets *as their body* — credential reads, session mints, token
issuance, password resets, key material — so their bodies are **never
recorded**, regardless of the path config. The **primary** check is
single-sourced: `classify_body_exclusion` delegates to the authoritative
`broadcast.events.classify_op`, and any op it calls `credential_read` /
`credential_mint` / `credential_write` / `credential_use` (its curated `_CREDENTIAL_*_OPS`
sets in `broadcast/events.py`, for example `vault.kv.read` and
`vault.kv.put`, plus the ops a connector declares in its own
`op_classes.py`, for example `harbor.robot.create` and
`k8s.secret.create`) never records a body here either. Those ops carry
structured secret bodies (`{"data": {"password": …}}`) whose opaque
values have no in-leaf label the shape net could catch, so this
delegation — not the pattern net — is what protects them, and the two
planes cannot drift. The vSphere guest-ops composites that log into the
guest (`vmware.composite.vm.guest.{process.list,env.read,file.read,file.write,program.run}`)
are declared `credential_write` in `vmware_rest/op_classes.py` for the same reason: their guest OS
password rides the downstream vim `NamePasswordAuthentication` block in the
*request* body, not an op param or a declared property, so this `classify_op`
delegation — not the shape/pattern net — is what keeps their vendor-call
bodies from ever being recorded (`net.show` is not pinned: it sends no
in-guest login). On top of that, a **broadening net** covers generic
(`METHOD:/path`) ops and hand-authored tags the typed classifier does not
see: case-sensitive `fnmatchcase` globs (`SECRET_FAMILY_PATTERNS`, e.g.
`*token*`, `*secret*`, `*login*`, `*.auth.*`, `*:*/key`), case-insensitive
words (`SECRET_FAMILY_WORDS`: `licen`, the stem of license and licence,
because a vendor path keeps the vendor's spelling such as `/License-Keys`)
plus token-split descriptor tags (`SECRET_FAMILY_TAGS`, so hyphenated
compounds like `secret-read` / `credential-mint` match). Over-exclusion
is deliberate — declining to record a benign body only loses debugging
exhaust; under-exclusion leaks.

| Family | Source | Records body? |
| --- | --- | --- |
| secret-bearing (credential-read / -mint / -write) | **single-sourced** with `broadcast.events.classify_op` (`_CREDENTIAL_*_OPS`) | never |
| secret-bearing (generic / tag-declared) | broadening `SECRET_FAMILY_PATTERNS` globs + case-insensitive `SECRET_FAMILY_WORDS` + token-split `SECRET_FAMILY_TAGS` | never |
| destructive / delete-shaped | **single-sourced** with the grant guard's built-in list of delete names (`DELETE_SHAPED_OP_ID_PATTERNS` in `meho_backplane/delete_names.py`) + HTTP `DELETE` + `destructive` tag + a vendor delete action name (`Destroy`, `Delete`, `Remove`, `Unregister`, also after a vSAN prefix, or an `action=delete` query; the ingest parser's word list in `meho_backplane/delete_names.py`) | never |
| everything else | — | yes (subject to F2.2) |

The destructive family is **single-sourced** with the delete-shaped
classifier at `operations/service_grants.py` (`_delete_shaped_reason_by_pattern`
/ `_delete_shaped_reason_by_descriptor`) so the two lists cannot drift;
`classify_body_exclusion` reads the same `Settings` tuple rather than
re-declaring it. The vendor action name is the third sign (#4632): a
VI-JSON delete such as `POST:/VirtualMachine/{moId}/Destroy_Task` is a
`POST`, so neither the method nor a pattern catches it. The classifier
reads the parser's word list from `meho_backplane/delete_names.py` (a module
that imports nothing from MEHO) and puts such an op in the `destructive`
family, so its body is never recorded. This honours the pending cross-ref amendment to
[`governed-delete-operations.md`](../decisions/governed-delete-operations.md)
noted in the flight-recorder decision's "Interactions with sibling
decisions" section — the destructive family joins the hard-exclusion set
now; the reciprocal pointer back from that doc is the deferred edit. When
the `destructive` safety tier ([#3196](https://github.com/evoila/meho/issues/3196))
lands, the classifier already covers it via the tag it promotes.

Deployment specs and depot credentials are kept out of trace bodies like
credential writes: the operations that send a domain spec, an SddcSpec or the
depot password (`sddc.domain.validate` / `create`,
`installer.sddc.spec.validate`, `installer.sddc.bringup.start` / `retry`,
`installer.composite.sddc.bringup`, `installer.system.depot.set`) carry the
tag `credential`, a secret tag word (`SECRET_FAMILY_TAGS`).
The ingested (`METHOD:/path`) copies of the same VCF calls have no such tag.
`SECRET_FAMILY_PATTERNS` names them, so their bodies are not recorded either:
`POST:/v1/domains`, `POST:/v1/domains/validations`, `POST:/v1/sddcs`,
`POST:/v1/sddcs/*` (validate, resource calculation, the discovery logins),
`PATCH:/v1/sddcs/*` (retry), `GET:/v1/sddcs/*/spec`,
`PUT:/v1/system/settings/depot` and `PATCH:/v1/system/proxy-configuration`.
Status reads such as `GET:/v1/sddcs/{id}` keep their bodies.

The dispatcher's error path uses the same secret check (#4854). For an
operation that `classify_op` pins as `credential_write`, or whose tags
have a word from `SECRET_FAMILY_TAGS`, the vendor's text in an error
result is replaced with one fixed text before the audit row is written
(`operations/_vendor_text.py`, through the shared
`families.secret_tag_tokens`). So the error result and the audit row of
such an operation keep no vendor text either. The details are in
`docs/codebase/error-message-shape.md` ("The info-leak boundary").

**F2 uncertainty (the F5 degrade)**. Any state the engine cannot *prove*
fully redacted returns `uncertain=True`, which the caller must map to
operator-only visibility. Uncertainty triggers:

| Trigger | Outcome |
| --- | --- |
| headers not a mapping | no headers recorded, uncertain |
| unparseable / binary / unknown non-JSON body | body omitted, uncertain |
| XML body | body omitted, fault-type digest + SHA-256 recorded, uncertain |
| malformed JSON | body omitted, uncertain |
| truncated mid-token (`truncated=True`) | parsed prefix scrubbed, still uncertain (a split secret matches no shape) |
| body-path config fault at match time | body omitted, uncertain |
| unplaceable op family (missing/blank op id) | body omitted, uncertain |

A *placed* family exclusion is **certain** (the omission is deliberate and
safe, so the trace stays agent-readable with a blank body); only an
*unplaceable* op is uncertain. Fail-closed composition: a span is
uncertain if any one artefact is uncertain.

Adversarial coverage lives in
`backend/tests/test_flight_recorder_redaction.py` (129 cases): synthetic
`PLACEHOLDER`-shaped secrets planted in unknown headers, allowlisted
header values, declared and undeclared nested body paths, oversized bodies
truncated mid-token, malformed JSON, and binary bodies — none survive, and
uncertainty fires wherever proof is impossible.

## Per-connector structural redactors

The Tier-1 engine keys on **labelled** secret shapes inside string leaves
(`password=…`, `Bearer …`). A structured payload whose secret is an
arbitrary, operator-chosen value with no in-leaf label slips through by
design — a Kubernetes `Secret`'s base64 `data` map, an ArgoCD repository
`sshPrivateKey`. Those are closed at the **connector boundary** by small,
pure, structural redactors the read handlers apply to their own output
before it reaches the JSONFlux reducer / result handle, the audit row, or
the broadcast feed. Each is the same shape: a recursive walk returning a
new structure, matched to that connector's payload contract.

| Connector | Module | What it scrubs |
| --- | --- | --- |
| keycloak | `connectors/keycloak/redaction.py` | `ClientRepresentation.secret`, `UserRepresentation.credentials`, and the generic credential key names, recursively (#1394). |
| rabbitmq | `connectors/rabbitmq/redact.py` | `amqp://user:pass@` URI userinfo + any `*password*` / `*secret*` key (#2233). |
| kubernetes | `connectors/kubernetes/redaction.py` | Every `data` / `stringData` value of a `kind: Secret` object — replaced with a fixed placeholder + a `sha256:` digest, key names kept — in single-object, list, and dynamic `k8s.cr.*` reads (#3501). Also the kind-less items of a `SecretList` envelope and every annotation value of a Secret (keys kept), since an annotation such as `kubectl.kubernetes.io/last-applied-configuration` can repeat its values (#3841, #3878). |
| argocd | `connectors/argocd/redaction.py` | Repository credential fields (`password` / `sshPrivateKey` / `tlsClientCertKey` / `bearerToken` / `githubAppPrivateKey`) on `argocd.repo.list` (#3501). ArgoCD destination-cluster creds are dropped separately by `argocd.cluster.list`'s whole-`config` strip (#2855). |

The kubernetes redactor is deliberately **structural, not pattern-based**:
it redacts every Secret value regardless of whether the value matches a
named credential pattern, keeping the key inventory + a per-value digest
so a read still answers "which keys does this Secret carry?" without ever
returning the bytes. It leaves `k8s.secret.read_to_ref` (#3496) untouched
— that op returns only a Vault `secret_ref` + a SHA-256, never a `data`
map, so there is nothing for the walk to match.

The flight recorder reuses the same walk (#3841). The Kubernetes transport
hook (`connectors/kubernetes/_wire_span.py`) parses every JSON request and
response body and runs `redact_kubernetes_payload` over it before the body
reaches the shared F2 redaction path. The F2 engine on its own keys on
labelled shapes and would keep an opaque base64 Secret value, and ops such
as `k8s.apply` or `k8s.cr.info` are not secret-bearing families, so the
structural pass is what masks a Secret manifest or a Secret read on the
`vendor_call` span. The span's `response_object` summary is then built from
the redacted body, never from the raw response. A response body over the
64 KiB span cap is not handed to the F2 path at all: the hook passes an
explicit omission reason (`record_sdk_vendor_call(response_body_omitted=...)`),
the span stores `BODY_OMITTED_MARKER`, and the trace is marked uncertain.
This closes the case where the F2 cap cuts only a trailing newline, the cut
body still parses, and an unmasked Secret value would otherwise be kept.

### What an agent reads in the trace of a Kubernetes call

The stored trace keeps the Kubernetes API answer with the whole object, for
example the full pod definition of a pod list. Who reads what:

- **A person** (the console, `meho audit trace`, `GET /api/v1/audit/{id}/trace`
  and `GET /api/v1/audit/traces`) reads the stored trace as it is.
- **A service login** (a paired add-on) reads the stored traces of its own
  calls as they are, on the same REST routes.
- **An agent login** reads a copy on the two REST trace routes.
- **The trace handle** on a `call_operation` answer
  (`flight_recorder_trace_handle`, paged with `result_query`) holds the copy
  for every caller. A person and a service login read the stored trace on
  the REST routes, in the console and with `meho audit trace`.

In the agent's copy, each span of a Kubernetes call (connector product
`k8s`, or an operation id that starts with `k8s.`) goes through
`connectors/kubernetes/trace_agent_view.py::agent_view`, at any depth of the
span (pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs,
CronJobs, pod templates in custom resources, the items of a list):

- Each `env` list goes through the same secret rules as the direct answer
  of an operation (`operations/_secret_values.py::hide_secret_values`):
  `scrub_secret_named_values` with numbers hidden, then
  `hide_secret_text_leaves`. So the value of an entry with a secret-shaped
  name (`DB_PASSWORD`, `API_TOKEN`) becomes `[REDACTED:param_name]`, and a
  secret field inside a text value is hidden. Plain values (`LOG_LEVEL`)
  stay. The names, an entry with `valueFrom` and every `envFrom` entry stay.
  `test_flight_recorder_k8s_agent_view_same_rules.py` runs the same Pod and
  Deployment through both paths and checks that they hide the same env
  values.
- Each `command` and `args` pair goes through the command-line pass of the
  `k8s.job.create` approval preview (`ops_write_preview._hide_command_line`).
  The words stay. Hidden are the value of a secret-named `NAME=VALUE` or
  `--name=value`, the argument after a secret flag (a password flag and its
  value on a command line), the
  password in `user:password` after `-u`, the password in a URL and tokens
  with a known vendor prefix. The script after `sh -c` is read as a shell
  script. On a container command line, the pass counts `-p` as a password
  flag after any program. So the word after it is hidden in the copy, also
  when it is not a password (for example the folder of `mkdir -p`).
- An annotation value that is a JSON object or list (the
  `kubectl.kubernetes.io/last-applied-configuration` annotation holds a
  whole earlier object) is cleaned by the same walk. Each text inside it
  also goes through `command_line.hide_in_text`. Then it is written back
  as JSON. A last-applied value that is not such JSON becomes
  `[MEHO-REDACTED:last-applied-configuration]`. Other annotation values go
  through `command_line.hide_in_text` (the password in a URL, tokens with a
  known vendor prefix).

Nothing else in the span changes: `managedFields` and plain values stay as
they are in the stored trace. The spans of every other connector
are copied unchanged. The copy is made when the agent reads, so the stored
trace stays as it is (`flight_recorder/agent_view.py`). When a trace holds
a Kubernetes span, the walk runs in a worker thread (`asyncio.to_thread`),
and its time grows in line with the size of the trace. When the copy cannot
be made (a body nested too deep), the agent gets no trace. Tests:
`test_flight_recorder_k8s_agent_view.py`,
`test_flight_recorder_k8s_agent_view_reads.py`,
`test_flight_recorder_k8s_agent_view_same_rules.py`.

## References

- Parent goal: [#800](https://github.com/evoila/meho/issues/800)
  (G11 Agentic ops runtime) §"trust boundary has to be the API".
- Parent initiative: [#805](https://github.com/evoila/meho/issues/805)
  (G11.4 Safety) §Approach for the tiered design.
- Tasks: [#1070](https://github.com/evoila/meho/issues/1070),
  [#1071](https://github.com/evoila/meho/issues/1071),
  [#1073](https://github.com/evoila/meho/issues/1073),
  [#1074](https://github.com/evoila/meho/issues/1074).
- Seam: `dispatcher._execute_and_audit_inner`
  (`backend/src/meho_backplane/operations/dispatcher.py`) calls the
  C1-b middleware (#1071, `_apply_redaction_middleware`) before
  `_reduce_or_error`.
- YAML-as-package-data precedent:
  `backend/src/meho_backplane/operations/ingest/catalog.py` +
  `catalog.yaml`.
- Reconstruct-sense replay (#1011):
  `backend/src/meho_backplane/audit_query/replay.py`.
- Microsoft Presidio (Tier-2; #1072):
  <https://github.com/microsoft/presidio>.
- Flight-recorder redaction (F2; #3213): decision
  [`docs/decisions/dispatch-flight-recorder.md`](../decisions/dispatch-flight-recorder.md),
  Initiative [#3207](https://github.com/evoila/meho/issues/3207); library
  `backend/src/meho_backplane/redaction/flight_recorder/`; single-sourced
  destructive classifier `operations/service_grants.py`
  (`DELETE_SHAPED_OP_ID_PATTERNS` in `delete_names.py`).
