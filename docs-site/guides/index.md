# Do real work

You have a running backplane and a connected client. This section is
the bridge from "connected" to "operating real infrastructure": each
guide is a task-shaped, start-to-finish walk you can execute against a
fresh deploy.

Work through the first three in order — each builds on the previous
one:

| Guide | What you will have at the end |
|---|---|
| [Register targets and secrets](targets-and-secrets.md) | Your systems registered as targets, credentials staged in your secret store, and a green probe proving MEHO can reach and identify each one. |
| [Run your first operations](first-operations.md) | The discover → groups → search → preview → call ladder, exercised end to end against a real target, including how to page large results and what the safety flags mean. |
| [From a fresh install to the first VMware call](first-vmware-call.md) | A shortcut for a vCenter on a fresh install on your own Kubernetes: its address allowed, the target added, its login stored, a green probe and a first read. |
| [Watch your estate with sensors](sensors-quickstart.md) | A sensor evaluating a real check on a schedule, a dashboard rolling it up, and a triage walk of the five-state vocabulary when something breaks. |

Then, when an operation needs a second pair of eyes:

| Guide | What you will have at the end |
|---|---|
| [Approvals and break-glass](approvals-and-break-glass.md) | What waits for approval and who may approve it, how to approve in the web interface or on the command line, how a **single operator** approves their own change as a MEHO-Admin, the emergency switch for deployment admins, and how to prove to an auditor which way your deploy runs. |
| [Who is calling: person, personal agent, service agent](who-is-calling.md) | Which kinds of caller MEHO knows, how it tells them apart, and what runs at once for each kind today. |
| [Add a tenant](tenant-bootstrap.md) | A new tenant with its role groups and first users, each change approved by a person, a first login that shows the new tenant, and a first read from Vault that shows the key names of a secret. |
| [One person in several tenants](several-tenants.md) | A second tenant in Keycloak with its own Vault login role, a person in both tenants, and a switch between them in the web interface, on the command line and in MCP. |

## Go deeper

Once the core loop is second nature, these guides cover the rest of the
backplane — reach for whichever the task in front of you needs:

| Guide | What it covers |
|---|---|
| [Topology](topology.md) | The dependency graph: blast-radius (`dependents`), reachability (`path`), and how a resource gets into the graph. |
| [Broadcast](broadcast.md) | The cross-operator activity feed — read it, announce intent, watch it live, and the read-before-start discipline. |
| [MEHO on your phone and laptop](phone-and-laptop.md) | Sign in and approve with a passkey: Face ID, Touch ID, a fingerprint or Windows Hello. |
| [Your tools: sign out one tool](your-tools.md) | See which tools you used, and stop one of them while your other tools keep working. |
| [Memory and knowledge](memory-and-knowledge.md) | Two durable stores: scoped, TTL'd memory and the tenant knowledge base, and which belongs where. |
| [Agent sessions](agent-sessions.md) | Keep uploaded agent sessions in your own object storage: turn the store on with Helm values, rights, retention and quarantine. |
| [Audit forensics](audit-forensics.md) | Reconstructing "who did X to Y and when" from the append-only ledger, and tracing an agent session end to end. |
| [The policy file](policy-file.md) | Keep the categories and classifications of operations in one file: validate it, see a diff, and import it after an admin approves. Off by default. |
| [The settings file](settings-file.md) | Export a tenant's policies, conventions and targets as one file, import a file after a preview of every change, and read who changed what and when. REST only for now. |
| [Flight recorder](flight-recorder.md) | The redacted per-dispatch record of the vendor traffic behind an audit row — what it captures, and who can read it back. |
| [Runbooks](runbooks.md) | Authoring versioned, multi-step procedures and running them one gated step at a time. |
| [Hosted agents](hosted-agents.md) | Setting up an AI agent that MEHO runs on the server: its identity, its prompts, its tools, its permissions, and how to run it and check what it did. |
| [Scheduler](scheduler.md) | Firing agent runs on cron / one-off triggers, and the durable-credential behavior that keeps them running unattended. |
| [Event ingestion](event-ingestion.md) | Firing a governed agent run from an authenticated external webhook — a monitoring alert or a registry action. |
| [Satellite gateway](satellite-gateway.md) | Remote check execution for networks the central instance cannot dial. |
| [Windows estate and in-guest execution](windows-and-guest-execution.md) | Governing Windows Server, Active Directory, DNS, failover clustering, SQL Server, and Hyper-V, and running an approval-gated program inside a VM's guest OS. |
| [Add-ons](add-ons.md) | How a separate product pairs with the backplane and stays under its policy, approvals, and audit. |

!!! tip "When a guide and your deploy disagree"

    These guides are written against the product version this site
    version documents (see the version selector). If a command or
    error message differs on your deploy, check that your CLI and
    backplane versions match the docs version you are reading —
    then [file a docs issue](https://github.com/evoila/meho/issues):
    a guide a fresh user cannot execute verbatim is a bug.
