## Note
**Action needed.** Seven operations move from risk level `safe` to `caution`: `gh.composite.issue_create`, `gh.composite.issue_comment`, `gh.composite.project_item_add`, `gh.composite.project_item_set_field`, `gh.composite.sub_issue_add`, `rabbitmq.request` and `targets.probe`. A person in the web console still runs them at once; an agent or a service login waits for a person unless the agent rules, a standing grant or a run approval let it run.

## Action
If an agent or a service login runs one of these operations without a person, add an agent rule for `caution`, or make a standing grant for it.
