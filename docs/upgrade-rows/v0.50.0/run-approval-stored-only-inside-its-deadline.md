## Note
A person approves a run approval only inside its deadline (`expires_at`). An approve that arrives after the deadline answers 409 and stores nothing: the request is not approved, no successful approve is recorded, and the run gets no cover from it. This also holds for an approve that waited for the lock of its sign-in or of the row past the deadline.

## Action
Approve a run approval before its deadline. When the deadline passed, the run asks again with a new request.
