---
type: added
---
Resync as a secret manager, read by Resync server tokens and referenced as `{{vault.KEY}}` in variables

- A Resync token stores the engine URL (default `https://engine.resyncsecrets.com`) and the organisation id; Coolify reads the namespace `o-<organisation>`
- A resource reads one entry, or every entry of one environment, of a project mount `p-<project>`
- Ids are checked against Resync's grammar before any request, and errors name Resync without the token or a value
