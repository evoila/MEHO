## Note
Error texts leave out more of a vendor answer that can hold a secret. A Hetzner Robot answer that is not JSON gives its status and size, not its first 200 characters. A failed GitHub App token call gives GitHub's `message` field in place of "Body excerpt", and a broken token answer gives only its size. In a validation error of a FastAPI or pydantic API, the `input` of a field whose `loc` names a secret (for example `password`) shows `[REDACTED:param_name]`, in the answer and in the audit row.

## Action
None. A script that read "Body excerpt" from a GitHub App token error reads "GitHub said" now.
