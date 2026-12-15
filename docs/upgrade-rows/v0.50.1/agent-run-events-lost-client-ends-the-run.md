## Note
A hosted agent run that is started with the event stream (`POST /api/v1/agents/{name}/run/events`) ends at once when its client goes away before the run gave its last event: the run stops, and its row is `cancelled` with `error` set to "the client of the event stream went away before the run ended". A run that gave its last event before the client went away keeps `succeeded` or `failed`.

## Action
None. A client that lost its stream reads the end state with `GET /api/v1/agents/runs/{run_id}`; to get the answer, it starts the run again.
