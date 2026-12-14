## Note
A hosted agent run that a platform admin starts acts with the agent's own login, with the `operator` role at most. The audit rows of the run's tool calls carry no `tenant_role_source: platform_admin` field. In release 0.49 they could carry it. This holds for new rows: an audit search that goes back into release 0.49 can find older tool rows with the field. The audit row of the person's own request keeps the field. The request row of a streamed run that lost its client names the person, not the agent.

## Action
None. An audit search on the field finds requests only.
