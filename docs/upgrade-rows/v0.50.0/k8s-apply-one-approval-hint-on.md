## Note
The switch `K8S_APPLY_ONE_APPROVAL_HINT` is on by default from release 0.50. After the upgrade, the one-line summary of `k8s.apply` in every `search_operations` answer is "Server-side apply one or more manifests in order, in one call; one approval covers the whole call." The longer texts of this switch reach an agent only while `OPERATION_CONTRACT_GUIDANCE` is on, and that switch stays off. The risk level, the approval rule and the parameters of `k8s.apply` do not change.

## Action
None. To get the old summary back, set the switch with Helm: `extraEnv: [{name: K8S_APPLY_ONE_APPROVAL_HINT, value: "false"}]`.
