## Note
Who may make a standing grant now follows the one approve rule: the role of the person who makes the grant, the level in force of a call on the grant's target, and the stricter entries `approvals.levels` and `approvals.operations` of the stored policy files. So with `approvals.levels.dangerous: Admin` an Operator can no longer make a grant that runs a `dangerous` operation; REST answers `403 approval_group_required` and names the roles that may. With the default policy nothing changes. Grants made before the upgrade stay. See https://github.com/evoila/meho/blob/main/docs/codebase/service-principal-grants.md.

## Action
None. If your policy file sets a stricter approver for a level, an Admin makes the standing grants at that level.
