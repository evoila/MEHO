## Note
`meho policy explain` now asks the same approve rule as the approve itself. So the part "may I approve my own request?" of explain can now say yes where it said no, for example for an Operator's own `dangerous` request. Explain keeps the two parts callers read: the answer and the approvers.

## Action
No action. A script that read explain's old approval answer reads the new one.
