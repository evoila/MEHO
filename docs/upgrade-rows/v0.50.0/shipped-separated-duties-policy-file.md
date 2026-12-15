## Note
The shipped policy file `deploy/policy-profiles/separated-duties.yaml` has no `routing` section any more: a `routing` section limits nobody. The file now has `approvals.levels` with `dangerous: Admin`, so an Operator cannot approve a `dangerous` change and an Admin approves it. Its categories are names for people and decide nothing. The shipped file `deploy/policy-profiles/small-team.yaml` no longer shows an "always wait" example entry: MEHO refuses a new such entry.

## Action
If you imported the old "separated duties" file and want its rule, import the new file. To ask for an Admin for one operation only, name it under `approvals.operations` of your policy file.
