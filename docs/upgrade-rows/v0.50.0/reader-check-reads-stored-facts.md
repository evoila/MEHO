## Note
A caller with the Reader role is refused at once, with the code `insufficient_role`, for every operation whose stored facts say that it changes rights, or that it stores or makes a credential. This holds at every risk level, also at `safe`, and also when the operation declares its effect as a read. For an imported operation, MEHO takes the credential kind from the operation's class. MEHO stores no approval request for such a call. A plain read runs for a Reader as before. See https://github.com/evoila/meho/blob/main/docs/codebase/agent-permission-model.md.

## Action
Give a person the role that the change needs: Operator, or Admin for an operation that needs the Admin role. No schema action.
