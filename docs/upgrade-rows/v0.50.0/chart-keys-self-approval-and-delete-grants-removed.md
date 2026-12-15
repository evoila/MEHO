## Note
The Helm chart no longer has the keys `config.approvalAllowSelfApproval` and `sandboxMode.deleteGrantsFromApi`. MEHO reads neither setting for a decision, so without them every call gets the same answer and MEHO starts as before. Helm refuses a values file that still sets one of them ("additional properties ... not allowed"), and the upgrade does not run. The keys `config.freshSignInMaxAgeSeconds` and `config.approvalSignInLevel` are gone too: the row "An approval needs only a normal session" on this page says what to do with them.

## Action
Remove `config.approvalAllowSelfApproval` and `sandboxMode.deleteGrantsFromApi` from your values file before the upgrade. The row about the keys `config.policy.*` and `sandboxMode.*` on this page says what to do with those.
