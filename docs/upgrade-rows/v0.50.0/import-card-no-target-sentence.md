## Note
The plan and the approval card of a tenant's policy import get one new key next to the per-role list `runs_at_once`, when the list names an operation: `runs_at_once_note`, with the sentence "The list is worked out with no target, so on a high-risk target a listed call can wait for a person." Every reader gets it: REST, the web console, the MCP approval tools, `preview_operation` and the policy history. `meho policy diff` prints it as one `note:` line after the list. No call gets another answer. A tenant import that lists an operation and waits for approval during the upgrade has a card without the sentence. After the upgrade nobody can approve that request, and MEHO says: "The import would do something else now than the card shows, so nobody can approve it. Make a new request."

## Action
Nothing to do, unless a tenant's policy import waits for approval during the upgrade: send that import again after the upgrade. A script that reads the plan can ignore the new key.
