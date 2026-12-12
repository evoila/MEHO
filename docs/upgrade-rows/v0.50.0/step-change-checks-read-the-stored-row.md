## Note
For a step of a multi-step operation, the Reader check and the read-only check of an MCP profile read the stored row of the step's operation: its level, its approval marks and its facts. The level the handler of the multi-step operation gives the step counts only when it is stricter. A step whose operation has no stored row counts as a change. So a Reader's agent, a Reader's hosted run and a session with a read-only MCP profile are refused such a step with the Reader's words or the profile's words, also when the handler names it a read, and the step is not sent. A step whose operation is stored as a plain read at `safe` runs for them. The level a step waits at for approval does not change.

## Action
Nothing to do for the built-in operations: no built-in multi-step operation at the level `safe` declares a step with no stored row.
