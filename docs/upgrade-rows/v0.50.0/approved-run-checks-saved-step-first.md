## Note
At the resume of an approved multi-step run, MEHO checks the saved step that waited for the approval first, before the run enters again. When the approval does not cover that step (for example its level rose since the approval), nothing of the run is sent, also not a credential read that a resume may send a second time. The answer is the step's refusal (rule `level_rose_since_approval`). The refusal row in the audit is on the parent operation, not on the step.

## Action
Nothing to do. A script that looks for the step's denied audit row finds it on the parent operation.
