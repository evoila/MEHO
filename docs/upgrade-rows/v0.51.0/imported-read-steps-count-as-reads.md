## Note
A step of a multi-step operation counts as a read when the stored row that the call would use says it is a read: the tenant's own row first, then the built-in row. So a step that calls an imported API counts as a read once a person or a pack confirmed its effect `read`, and a Reader can now run a multi-step read whose steps are all confirmed reads; before, every imported step counted as a change and the Reader was refused. A step with no row, or with no confirmed effect, still counts as a change. A tenant's own row counts for that tenant only, also when it declares a change under the key of a built-in read: then the multi-step operation counts as a change for that tenant.

## Action
None. To let a Reader run a multi-step read with imported steps, confirm the effect `read` of those imported operations (Connectors, review the imported group).
