## Note
The policy gate lets an agent that acts for a person with the Reader role run `safe` operations at once. The web console call route (`POST /ui/operations/call`) and the API call routes (REST and MCP) ask for the Operator role today. So this holds where a Reader's call reaches the gate: a hosted agent run of a Reader. A Reader and the agent of a Reader may not ask for a change. An operation that declares its effect as a read is no change at any level: in a hosted agent run of a Reader, its call gets the answer of its level. For example, `vault.kv.read` in a hosted agent run of a Reader waits for a person.

## Action
Nothing to do.
