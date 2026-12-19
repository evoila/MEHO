## Note
`targets.probe` moves from risk level `caution` back to `safe`, with no approval. It only reads the system, at the address a person approved when the target was registered and with the target's own stored login, and it stores what the system answered on MEHO's own target row. So an agent or a service login probes a registered target at once, with no second approval after the registration. A Reader is still refused, a health check never runs it, and a satellite runner never takes it as a read. The first start after the upgrade sets the stored row to the new level, unless the row is turned off or holds other values set by hand.

## Action
None. If agents must wait for a person before a probe, raise its risk level with `meho connector edit-op targets-registry-1.x targets.probe --safety caution`.
