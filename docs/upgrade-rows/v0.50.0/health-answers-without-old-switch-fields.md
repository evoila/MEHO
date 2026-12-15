## Note
`GET /ready` and `GET /api/v1/health` no longer have the field `sandbox_mode`. `GET /ready` no longer has `features.policy`, `features.approval_queue.sandbox_mode` or `features.approval_queue.effective_posture`. `GET /api/v1/health` no longer has `approvals.effective_posture`, and `meho status` no longer prints a sandbox line. `GET /api/v1/policy/classification` no longer has the field `enabled`. Test mode keeps its own field `yolo_mode`.

## Action
If a dashboard or a script reads one of these fields, remove that read. Read `yolo_mode` to see whether test mode is on.
