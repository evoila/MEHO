## Note
A platform admin whose role group in a tenant is Readers is no longer refused as a Reader when they ask for a change in that tenant themselves. Before, MEHO refused such a call with `insufficient_role` and the Reader sentence, and it refused the re-run of the person's own approved request after a failed run for the same reason. Only this one refusal is gone: every other check of the call and of the re-run decides as before. A Reader who is not a platform admin is refused as before. A machine login with the platform admin claim keeps its own role.

## Action
None. Check who is in the platform admin group: the Reader rule refuses none of its members when they ask for a change themselves.
