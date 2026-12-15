## Note
The key `rights_changes` of an agent rule has no effect any more. A stored policy file with it stays valid. A change of rights is now `dangerous` on a normal target, and `destructive` on a target marked high risk and inside MEHO. The risk level and the agent rules decide when it runs. See https://evoila.github.io/meho/latest/guides/policy-file/.

## Action
Remove `rights_changes` from your policy file when you edit it next. Check the agent rules that should let agents change rights.
