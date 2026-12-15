## Note
Scoped `agents` rules in `policy: v1` (`connectors` and single-role `roles`) now take effect directly when MEHO decides a call instead of requiring an unscoped rule across all eligible roles. New imports refuse the obsolete `rights_changes` key (already-stored files remain readable with the key ignored). Policy import previews and limit-lowering warnings now cover `service_agent` rules (`service_agent_runs_at_once` and `agents_above_limit`) alongside `personal_agent` rules.

## Action
Remove `rights_changes` from any `policy: v1` file before importing it again, and review any stored connector-scoped or single-role `agents` rules because they now apply directly at call time.
