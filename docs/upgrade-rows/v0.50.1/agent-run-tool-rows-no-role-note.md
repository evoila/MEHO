## Note
A hosted agent run that a platform admin starts acts with the agent's own login, with the `operator` role at most. The audit rows of the run's tool calls carry no `tenant_role_source: platform_admin` field. In release 0.50.0 and older they could carry it. This holds for new rows: an audit search over rows of release 0.50.0 or older can find tool rows with the field. The audit row of the person's own request keeps the field. The request row of a streamed run that lost its client names the person, not the agent. A streamed run that ends by an error that is not one of its events, for example a runtime that fails at its start, is stored as failed, with the error text. In release 0.50.0 and older such a run could be stored as succeeded.

## Action
None. An audit search on the field finds requests only.
