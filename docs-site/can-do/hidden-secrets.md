# Secret values stay hidden

An agent or a person does not see a password, a token or a key in the
result of an operation.

## What it does

MEHO hides secret values in three places:

- **In answers.** Every operation hides the value of each secret-named
  field in its answer, for example `password`, `token`, `api_key` or
  `client_secret`. This holds for the result, for the sample rows, and
  for the rows behind a result handle. Secret reads show the names of
  the keys, not their values.
- **In previews and approvals.** The preview of a change that waits for
  approval hides secret values. In a link, MEHO hides the user and
  password part and the values of signature, credential and token
  parameters. A decided approval request keeps no secret values.
- **In traces and records.** The flight recorder, the audit log, error
  text from a vendor and broadcast messages hide secret values too. The
  audit row keeps a keyed fingerprint instead of the value. Two equal
  values still give the same fingerprint, so you can see a repeat
  without seeing the secret.

More rules:

- MEHO also finds secrets in free text, for example private key blocks
  and labels such as `DB_PASSWORD=`.
- A built-in operation that makes a new credential stores it (in Vault,
  or for `vault.token.create_and_store` also in a Kubernetes Secret) and
  answers with the place, never the value. The answer of every operation
  that makes a credential hides secret fields like every other answer,
  also when a person asks for the value in the web console.
- A connector can mark a field that only looks secret, such as a date
  or a count, so that it stays whole.

## Where MEHO shows a secret value

MEHO shows a secret value only on a page of the web console, to a
person who signed in again at most 5 minutes before. The command line,
REST and MCP never show a hidden value.

- **A plain read stays as it is.** A call without `reveal_secret` gets
  its answer on the command line, over REST, over MCP and in the web
  console. The answer keeps every field. Each secret value is replaced
  by a placeholder, for example `[REDACTED:secret_value]`.
- **A call with `reveal_secret` outside the web console does not run.**
  On the command line, over REST or over MCP, nothing runs, and MEHO
  makes no approval request. This holds for every operation, also one
  that changes something. A call that fails an earlier check, for
  example a wrong parameter, gets the error of that check. A preview of
  such a call gets the same refusal as the call. For the rest, the
  answer depends on the call:
    - **A call that waits for its answer, to an operation that takes
      the flag, from a person's token or a service login.** The answer
      says `status: "denied"` with the reason code
      `reveal_console_only`. It holds one sentence with this rule and
      the address of the web console. A person runs the read there.
    - **A call with the flag and `async: true`.** The answer holds no
      address. REST answers HTTP 422 with the error code
      `reveal_secret_with_async`. The command line sends its call over
      REST and gets the same answer. MCP answers with an invalid params
      error that has the same code as its reason. The text says to send
      the call again without `reveal_secret`.
    - **An operation that does not take the flag.** This is an
      operation that never returns a value, for example
      `vault.kv.read_hidden`. The answer holds no address. It says
      `status: "error"` with the error code `invalid_params`.
- **An agent login and a service login never get a value.** In the
  first case above, a service login gets the sentence and the address,
  for a person to follow. An agent gets a refusal with no address. It
  says to call again without `reveal_secret`, or to ask a person.
  Automation uses an operation that takes a secret by its place in
  Vault, so it never holds the value.
- **The console asks for a fresh sign-in.** In the web console, a person
  asks for the value on the Operations page or the Vault page. The
  console shows the value only when the person signed in again at most
  5 minutes before. Otherwise nothing runs, and the console shows a link
  to sign in again. One sign-in covers every value the person opens in
  those 5 minutes.
- **Each shown value writes an audit row.** The row has the outcome
  `released`, and its field `shown_in` names the web console. `released`
  means that MEHO gave the answer with the value to the console page.
  The row does not prove that a person saw the value. A try that shows
  no value writes a row too, with the outcome `refused` or `failed`.
- **The risk level decides the wait.** Whether a person must approve
  first follows from the risk level of the call, as for every other
  call. See [Approvals](approvals.md). Approving does not run the
  operation, and the approval itself shows no value. Only the person
  who asked can get the value. That person opens the value page of the
  request, `/ui/secret-values/<id>`, and presses "Show value". The Vault
  page and the approval page link to it. This works once, and only for
  15 minutes after the approval. A second try is refused and shows no
  value.
- **No copy is kept.** MEHO stores no copy of the value. The page with
  the value tells every browser and proxy not to keep it: it says
  `Cache-Control: no-store`.

## Product versions

This works for every connector and every product version. It is a rule
of the MEHO core, not of one connector.

## State

- **Shipped** from v0.40.0, and extended in each release up to v0.45.0:
    - v0.40.0: secret reads show names, not values.
    - v0.42.0: every operation hides secret-named fields in its answer.
    - v0.43.0: a decided approval request keeps no secret values.
    - v0.44.0: more values are hidden in answers, previews and records.
    - v0.45.0: link secrets are hidden in approvals and traces. The
      Azure connector masks keys in traces.
- From v0.50.0, MEHO shows a secret value only in the web console, after
  a sign-in of at most 5 minutes. The command line, REST and MCP show no
  hidden value. See
  [Where MEHO shows a secret value](#where-meho-shows-a-secret-value)
  and the [upgrade notes](../install/upgrades.md#version-specific-notes).
- The [What's new](../reference/whats-new.md) page has the details of
  each release.

## Operator guide

- [Flight recorder](../guides/flight-recorder.md): what a trace holds
  and how it hides secrets.
- [Approvals and break-glass](../guides/approvals-and-break-glass.md):
  what an approver sees.
- [Register targets and secrets](../guides/targets-and-secrets.md): how
  MEHO reads a secret from your password safe.
