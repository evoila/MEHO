## Note
Break-glass self-approval and approver routing are gone: they no longer decide who may approve. `APPROVAL_ALLOW_SELF_APPROVAL` no longer lets a person approve their own change, and the own-approval rule for a token `caution` change is gone. The approve rule lets one person approve their own change up to the level their role allows. Three kinds of own request need a second person: a change that sets the password of your own login; a change of rights in MEHO's own login realm that you asked for with a token, the command line, MCP or an agent; and a change in MEHO's own login realm that can change the sign-in that MEHO asks for at an approval, also when you asked for it in the web console.

## Action
Remove `APPROVAL_ALLOW_SELF_APPROVAL` from your values if you set it. To ask for a higher role at a level, add an `approvals.levels` entry to the policy file; a person who has that role can approve their own request, except in the three cases of the note.
