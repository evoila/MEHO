## Note
The read scope of a service login is asked for every read, also when a standing grant or a run approval covers the call. A read on a target outside the scope is refused with the error code `read_scope_denied`, and the standing grant or run approval is not used for it. A read is a call with the HTTP method `GET` or `HEAD`, a `safe` call with no HTTP method, or an operation that declares a read that changes nothing. A level that a person raised does not make a read a change, and neither does the level a multi-step operation gives its step. A change under a standing grant or a run approval keeps the rules of the grant or the run approval. A service login with no read scope gets the same answers as before.

## Action
If a service login with a read scope must read a target under a standing grant or a run approval, add the target to its read scope with `meho service-principals read-scope set`. No other action.
