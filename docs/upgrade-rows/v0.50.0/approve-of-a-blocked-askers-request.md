## Note
The approve of a request whose login that asked is blocked (by its id, or an agent by its agent name) is refused, and nothing is stored: `POST /api/v1/approvals/{id}/approve` and `/decide` answer `409 principal_blocked`, the web console shows a banner, and the request waits. A block that comes after the approve ends that approval: its run, a run by the one who asked and a re-run (`asker_blocked`) run nothing, also after the block is lifted.

## Action
None. To let a blocked login's request run, lift the block, then approve the request.
