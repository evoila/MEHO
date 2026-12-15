## Note
Every start makes the same three changes as the database step of 0.50, ahead of the first request: a per-operation edit with "approval on" becomes the risk level `destructive`, an "approval off" flag is cleared and the risk level stays, and a live sandbox delete grant ends. So an edit or a grant that 0.49 stores after the database step (with your own PostgreSQL, or with a rolling update) is converted at the next start. A start and a policy edit of the same operation take turns, and the start waits at most 60 seconds for a lock. When it cannot make the changes, MEHO stops its start with a message and serves nothing.

## Action
Make no per-operation edit while a pod of an older release runs. If a start stops with this message, check the database for a session that holds a lock, then start MEHO once more.
