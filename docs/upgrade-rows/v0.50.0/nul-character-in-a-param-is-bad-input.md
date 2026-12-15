## Note
A call whose params hold a NUL character (the character with code 0) in a text or in a key name gets the answer `invalid_params`, for every operation: the entry has the `validator` `nul_character` and names the param. Before, a read with such a text ran, and a change that waits for approval got the answer "approval queue unavailable".

## Action
None. An agent or a script that sends such a text removes the NUL character and calls again.
