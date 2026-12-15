## Note
**Action needed.** `rke2.etcd-snapshot.save` is risk level `caution`. The snapshot runs as root and writes a file with all cluster data, Secrets too, on the server node. Its risk level decides when a call waits: a person in the web console runs it at once, an agent runs it when the agent rules let it, and a service login runs it under a standing grant or a run approval. Otherwise a person approves the call.

## Action
Tell the teams whose agents or runbooks save RKE2 snapshots. A scheduled snapshot job of a service login needs a standing grant for `rke2.etcd-snapshot.save` (`meho service-principals grants list`). No schema action.
