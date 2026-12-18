# The setup file of an imported connector

> Durable map of the export of a setup file. Update in lock-step with the
> code; a stale entry is a bug.

## Overview

People set up an imported connector after the import: they edit the group
texts, write texts for agents, set a category and labels, make an operation
stricter, switch operations on, and confirm the attributes of each group.
The setup file holds this work, so it can go to another MEHO.

- One read writes the file. It changes nothing.
- The file holds the SHA-256 checksum of each API file, not the API file. On
  the other MEHO, a person uploads the vendor's API file next to the setup
  file. (The import with a setup file is a separate task.)
- The file holds nothing that belongs to one install (see "What is never in
  the file").
- The same stored state gives the same file, byte for byte. Keys are sorted,
  every list is sorted, and the file holds no time of the export. So a
  second export with no change has the same checksum.
- All rows come from one read moment. On PostgreSQL the export runs in one
  read-only `REPEATABLE READ` transaction (`begin_one_snapshot`), the form
  of the topology walk. So a group confirmation that commits during the
  export is in the file whole (the mark and the new answers) or not at all.
- The agent instructions (`llm_instructions`) are in the file only for a
  tenant Admin. The operation detail read (`GET /api/v1/operations/{id}`)
  shows them only to a tenant Admin, and the export uses the same role
  check. An Operator can still export: the file then has no
  `llm_instructions` key in its operations, and `left_out` says
  `"llm_instructions: needs the Admin role"`.

The export is on REST and on the command line. Both need the role Operator
(like the review read):

| Way | What |
|---|---|
| REST | `GET /api/v1/connectors/{connector_id}/setup-file[?prefer=tenant\|builtin\|legacy]` (`api/v1/connectors_ingest.py`, `get_setup_file_endpoint`) |
| CLI | `meho connector export <connector_id> [-o file] [--prefer ...]` (`cli/internal/cmd/connector/export.go`). Without `-o` the file goes to stdout. The CLI first checks that the answer is a JSON object with the format name `meho-connector-setup` and version 1. Any other answer (for example a sign-in page with status 200) is an error, and nothing is written. With `-o` it writes through `privatefile.Write`: a private file (mode 600) in the same folder first, which then replaces the earlier file in one step. The CLI writes the bytes as the backplane sent them. When the backplane refuses the export (`422`), the CLI prints the sentence of the answer, which names the operation or group and the field to correct, and writes nothing. |

There is no MCP tool, no setting and no migration.

## Key types

- `operations/ingest/setup_file.py`
  - `begin_one_snapshot(session)` makes the rest of the transaction read one
    snapshot. It must come before any other statement.
  - `build_setup_file(session, *, connector_id, scope, reading_tenant_id,
    reading_sub, with_agent_instructions)` reads the stored rows and returns the file as
    a sorted dict.
  - `render_setup_file(content)` gives the bytes: JSON with sorted keys, an
    indent of two spaces, UTF-8, one newline at the end.
  - `setup_file_name(connector_id)` is the download name,
    `<connector_id>.meho-setup.json`.
  - `NoImportedOperationsError`: the connector has no imported operation.
    The REST read answers `404`.
  - `InstallValueInTextError`: a free text holds a value of this install or
    what looks like a credential (see "What is never in the file"). The REST
    read answers `422` in the one validation shape of the API description
    (`register_error` and `http_for` in `api/v1/_errors.py`):
    `{"detail": [{"loc": [], "msg": "<sentence>", "type":
    "setup_file_text_refused"}]}`. A wrong `prefer` gets FastAPI's own
    answer in the same shape, so the Go client reads both. The sentence names
    the place by its number in the file and the field, and never holds a
    path, a key or a text of the file.
- `ReviewService.get_setup_file` (`operations/ingest/service.py`) finds the
  connector the same way as the review read, with the same `409` (the id
  matches a tenant connector and a built-in one) and `404` answers.

## The format (version 1)

```json
{
  "format": "meho-connector-setup",
  "format_version": 1,
  "connector": {
    "connector_id": "example-rest-1.0",
    "product": "example",
    "version": "1.0",
    "auth_scheme": "bearer_token"
  },
  "api_files": [{"sha256": "<64 hex characters>"}],
  "groups": [
    {
      "key": "items",
      "name": "Items",
      "when_to_use": "Use for items.",
      "category": "inventory",
      "labels": {"team": "platform"},
      "confirmed": {"at": "2026-11-29T10:00:00+00:00", "by": "person"}
    }
  ],
  "operations": [
    {
      "method": "GET",
      "path": "/items",
      "parameter_schema_sha256": "<64 hex characters>",
      "group": "items",
      "is_enabled": true,
      "custom_description": "Lists the items.",
      "llm_instructions": {"when_to_call": "To find an item."},
      "category": null,
      "labels": {},
      "risk_level": null,
      "always_needs_approval": false,
      "deletes_at_import": false,
      "attributes": {
        "effect": "read", "credential": null, "changes_rights": false,
        "caller_address": false, "cannot_be_undone": false,
        "runs_caller_code": false, "turns_off_safeguard": false,
        "interrupts_service": false, "deletes": false
      }
    }
  ],
  "notes": [
    {"method": "DELETE", "path": "/items/{id}", "note": "approval_turned_off_at_source"}
  ],
  "left_out": []
}
```

Field by field, with the source:

| Field | Source |
|---|---|
| `format`, `format_version` | Constants `SETUP_FILE_FORMAT`, `SETUP_FILE_VERSION`. A change that a reader of version 1 cannot read raises the version. |
| `connector.connector_id`, `product`, `version` | The id the caller gave, and the scope MEHO found. |
| `connector.auth_scheme` | `ingested_auth_profile.auth_scheme`: only the name of the sign-in type. Not the secret field names. `null` when the import chose none. |
| `api_files[].sha256` | `spec_provenance.sha256`, one entry per checksum, sorted. Nothing else of that row. |
| `groups[]` | Each `operation_group` row of the connector's own scope (tenant, product, version, implementation) that holds an imported operation of the connector, sorted by `key`: `group_key`, `name`, `when_to_use`. A group id that points outside the scope gives no group. |
| `groups[].category`, `labels` | The policy entries that name exactly this connector and this group (`{connector, group}`, no `op`, no wildcard), from the install's policy document and the caller's tenant's. They are ordered by the rank of the policy matcher (`ClassificationEntry.rank`), so the more specific entry, then the tenant's, wins; labels add up. |
| `groups[].confirmed` | `null`, or the time (UTC) and the kind: `person`, or `connector_package` when a connector package confirmed it (`pack:` in `attributes_confirmed_by`). Never the login id. |
| `operations[]` | Each imported row (`source_kind = "ingested"`) of the scope, sorted by path, then method. |
| `parameter_schema_sha256` | SHA-256 of the stored parameter schema as compact JSON with sorted keys. The import on the other MEHO can check that its API file gives the same operation. |
| `group` | The group key, or `null` for an operation in no group (or in a group outside the scope). |
| `is_enabled`, `custom_description`, `deletes_at_import` | The row's values. |
| `llm_instructions` | The row's value, only for a tenant Admin. For any other caller the key is not there. |
| `category`, `labels` | The policy entries that name exactly this operation (`{connector, op}`, with or without `group`, no wildcard) and match it as the policy matcher does (`ClassificationEntry.matches`: every field, the group condition against the operation's present group), ordered by the matcher's rank. Then the `category` and `labels` of the overrides of this operation (install, then tenant). Later values win; labels add up. |
| `risk_level` | The highest override level above the row's own level, or `null`. |
| `always_needs_approval` | `true` when an override turns approval on and the row's own flag is off. |
| `attributes` | The nine attributes (`stored_answers` in `group_attributes.py`): seven stored on the row, the credential class and the caller-address mark from the floors. An attribute nobody confirmed is `null`. |
| `notes[]` | One note per operation with an override that turns approval off: `approval_turned_off_at_source`. The reason text of that override is never in the file. |
| `left_out` | `[]` for a tenant Admin; `["llm_instructions: needs the Admin role"]` for any other caller. |

The overrides and the policy entries read are those of the install
(`tenant_id IS NULL`) and those of the caller's tenant. An override that
lowers nothing and raises nothing (the same level as the row) is not in the
file.

## What is never in the file

A test reads the file and checks each one
(`tests/test_api_v1_connectors_setup_file.py`):

- tenant ids, target names or ids, credentials, secret paths, secret field
  names;
- the address of an API file (`spec_provenance.uri`), and how it was fetched;
- login ids of persons (who imported, who confirmed, who set an override);
- audit rows, approval requests, grants, embeddings;
- the reason text of an override that turned approval off;
- typed operations of a mixed connector, and groups that hold only typed
  operations.

People write free text, and a person can type such a value into it. So
before the export answers, it checks the whole file with one rule per kind
of value:

1. **The secret field names of the connector.** MEHO reads the names the
   connector stores: the secret fields of its login setup
   (`ingested_auth_profile.secret_fields`, the connector's row and the
   install row of the same product, version and implementation), and the
   `secret_fields` and `previous_secret_fields` of every audit row of a
   login setup of the connector (`meho_connector_profile_stamp`). A key of
   the file with one of these names, anywhere and at any depth, stops the
   export. A key counts when it is a name exactly as stored. It also counts
   when its letters and digits in the folded form (see below) are those of
   a name, so
   `access_code`, `Access-Code` and `ACCESSCODE` are the same name. A name
   with no letter or digit, such as `_`, counts only as itself. No name is
   left out.
2. **The unique values of this install**, in any string or key of the
   file, in any case. A value that is a UUID or has at least 16
   characters counts as plain text, whatever stands next to it. A shorter
   value (for example a short login id) counts as a whole word: only a
   letter, a digit or an accent mark next to it joins it to a longer word,
   in any script, so `ana` in `mañana` is part of a longer word. An accent
   mark belongs to the sign before it: a mark between a space and the
   value does not join the value to a word. `-`, `/`, `.`, `_`, `:`,
   a space and the start and end of the text are borders, and
   `/tenant-<id>` holds it. The values:
   - the address of each API file of the connector (`spec_provenance.uri`);
   - the tenant id (the connector's and the caller's);
   - the id and the secret path (`secret_ref`) of each target of the tenant;
   - the login id of each person of the tenant MEHO holds: the caller, and
     the ids in the audit rows of the tenant, in the API file and sign-in
     records of its imports, in the group confirmations (not a connector
     package), in the overrides and in the policy document;
   - the login id on each install row (no tenant) of the same connector
     (product, version and implementation): its API file and sign-in
     records, group confirmations and overrides. So a built-in import does
     not carry the login id of the person who imported it to another tenant.
3. **The names of the targets of the tenant** (`name` and `aliases`), in the
   free texts only, as whole words in any case: no letter, digit or accent
   mark of any script, `_` or `-` next to them. The free texts are the group `name`, `when_to_use`,
   `category` and `labels`, and per operation `custom_description`,
   `llm_instructions` (at every depth, keys too), `category` and `labels`. A
   path segment or a group key such as `vcenter` comes from the API file and
   is often also the name of a target, so those are not checked for names.
4. **What looks like a credential**, in every field of the file: every
   text at any depth passes `find_secret` in `kb/secret_check.py`, the same
   check an exported knowledge page passes, and every field as a whole
   passes MEHO's rule for secret-named fields (`scrub_secret_fields` in
   `redaction/secret_fields.py`): `{"password": "..."}` counts as a
   credential, although neither the key nor the value looks like one alone.
   The values the format itself defines are not credentials: an attribute
   of an operation with one of its allowed values counts as that value, for
   example `"credential": "write"`. The allowed values of the nine
   attributes come from `OperationFacts` in
   `operations/attribute_rules.py`, read from its types. Any other value of
   an attribute is checked like any text.

Every check compares a key or a text in two forms: as it is written to the
file, and in one folded form: Unicode NFKC, then case folding. Names and
values are folded by the same function (`_fold` in `setup_file.py`), so a
letter written with a separate accent mark and the same letter written as
one sign are the same, a wide letter such as K (U+FF2B) is `k`, and upper and lower
case are the same (`STRASSE` and `straße` both fold to `strasse`). A hit in
either form stops the export. Word borders are checked in the form where
the value was found. A separate accent mark belongs to the letter before
it, so after a letter it is never a word border.

A hit is refused with `422`. The answer names the place: a group or an
operation by its number in the file, any other part by its name (for
example `the connector part of the file`), and a key at the top of the file
as `the file`. It also names the field, for example `The text path of
operation 4 of the file holds the tenant id` or `The text key of group 2 of
the file holds the id of a target`. When the refused key is a field name of the
format (any key outside a free text, for example `product` of the
connector part or the attribute `credential`), no person can correct it,
and the answer names no field: `In
operation 1 of the file, a field name of the setup file is a secret field
name of the connector`. It also says that the connector cannot be exported
as a setup file: MEHO keeps the secret field names of every login setup of
the connector, earlier ones too, so a new name does not remove the old one. It never prints a path, a key or a
text of the file, and never the key inside a field. The groups and the operations are numbered in the
order of the file (sorted by key, and by path and method). MEHO never cuts or
changes the text itself.

## Read the file before you share it

The check finds the values MEHO stores and text that has the shape of a
credential. It cannot find everything:

- a secret written as plain text under a key that is not a secret name, with
  no credential shape;
- a value of this install written in a changed form: split, spelled out,
  encoded, or with a letter from another script that looks the same;
- a value written with two or more accent marks on one letter in another
  order;
- a target name inside a path or a group key (not checked on purpose);
- values MEHO does not store, such as other systems' credentials, people's
  names, or host names that are not target names.

A connector whose login setup ever named a field of the format (for example
`key`, `name` or `path`) as a secret field cannot be exported as a setup
file. A new name does not change this.

## Dependencies

- `operations/ingest/group_attributes.py` (`stored_answers`).
- `operations/ingest/spec_provenance.py` (`load_spec_provenance`).
- `policy/classification.py` (`RISK_LEVELS`, `has_wildcard`,
  `entries_from_document`, `ClassificationEntry`, `OpCoordinates`).
- `kb/secret_check.py` (`find_secret`, the check for a credential).
- `operations/attribute_rules.py` (`OperationFacts`, the allowed values of the
  nine attributes).
- `redaction/secret_fields.py` (`scrub_secret_fields`, the rule for
  secret-named fields).
- `api/v1/_errors.py` (`register_error`, `http_for`, the one `422` shape).
- `auth/rbac.py` (`require_role(TenantRole.TENANT_ADMIN)`, the role check of
  the operation detail read).
- The tables `endpoint_descriptor`, `operation_group`,
  `operation_policy_override`, `tenant_policy`, `spec_provenance`,
  `ingested_auth_profile`, `target`, `audit_log` (only its login ids).
- Tests: `tests/test_api_v1_connectors_setup_file.py` (the REST read),
  `tests/integration/test_setup_file_one_snapshot_pg.py` (one read moment,
  on PostgreSQL), `cli/internal/cmd/connector/export_test.go` (the CLI).

## References

- Spec ingestion and the review read: `docs/codebase/spec-ingestion.md`.
- Category, labels and the policy document: `docs/codebase/policy-classification.md`.
