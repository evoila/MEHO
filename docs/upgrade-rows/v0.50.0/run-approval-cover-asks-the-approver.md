## Note
MEHO stores the role of the person who approves a run approval. The run approval covers a call only while that stored role may approve the call, at the call's level in force and under the policy at the time of the call. A later change of the person's role does not end the cover.

## Action
Nothing to do. Such a call waits for a person's approval. To list it in a new run approval, the run first ends its live one (`POST /api/v1/service-principals/run-approvals/{id}/end`); while it is live, a new request for the same run gets 409. When a person who approved a run approval moves to a lower role group, the run approval keeps covering its calls: to end it, revoke it (`POST /api/v1/service-principals/run-approvals/{id}/revoke`).
