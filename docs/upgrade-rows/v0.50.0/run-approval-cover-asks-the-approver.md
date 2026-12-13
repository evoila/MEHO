## Note
A run approval covers a call only while the person who approved it may still approve that call.

## Action
Nothing to do. Such a call waits for a person's approval. To list it in a new run approval, the run first ends its live one (`POST /api/v1/service-principals/run-approvals/{id}/end`); while it is live, a new request for the same run gets 409.
