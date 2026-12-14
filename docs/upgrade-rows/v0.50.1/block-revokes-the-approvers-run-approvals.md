## Note
A block of a person revokes every live run approval that this person approved, in the scope of the block: the tenant of the block, or every tenant for a block in every tenant. Each revoke writes its own audit row. The answer of `POST /api/v1/principals/blocked` has a new field, `run_approvals_ended`, with the number of run approvals the block revoked. A run approval that is live at the upgrade and whose approver is blocked covers no call from this release on. The upgrade does not revoke it: it ends when its run ends, when a person revokes it, or at its end time.

## Action
None.
