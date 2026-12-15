## Note
Migration `0200` adds two tables for the results of a shadow run of the old policy evaluator. Release 0.50 never runs that evaluator and has no setting that turns it on, so MEHO stores no result in these tables. The read route `GET /api/v1/audit/policy-shadow` answers zero counts and an empty list of differences. Rows older than 30 days are removed. No `policy_shadow_*` metric counts anything.

## Action
None. The migration runs when MEHO starts.
