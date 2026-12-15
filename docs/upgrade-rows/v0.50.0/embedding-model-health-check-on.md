## Note
The switch `EMBEDDING_MODEL_HEALTH_CHECK` is on by default from release 0.50. After the upgrade, when the stored search vectors come from another model than `RETRIEVAL_EMBEDDING_MODEL` names, `/ready` and the `meho_status` tool show the new check `embedding_model`, which names both models. The check never makes MEHO not ready. An install whose stored vectors match the set model sees no change.

## Action
When the check shows, embed the stored vectors again (`python -m meho_backplane.retrieval.reembed` in the backplane container) and restart MEHO. To turn the check off, set the switch with Helm: `extraEnv: [{name: EMBEDDING_MODEL_HEALTH_CHECK, value: "false"}]`.
