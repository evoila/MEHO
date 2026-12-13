## Note
A secret-named field inside a text of an answer (a file, a manifest, a config) is hidden whole, also when its first word looks like a key and the value goes on after a space. Its mark is `[REDACTED:param_name]` where a value-shape mark such as `[REDACTED:api_key]` showed. This holds for the answer of a call and for the result of a satellite runner. See https://github.com/evoila/meho/blob/main/docs/codebase/redaction.md.

## Action
Nothing to do, unless a client reads the kind of the mark. No schema action.
