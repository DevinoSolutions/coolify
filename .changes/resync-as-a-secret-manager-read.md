---
type: added
---
Resync as a secret manager, read by Resync server tokens and referenced as `{{vault.KEY}}` in variables

- A Resync token stores the engine URL (default `https://engine.resyncsecrets.com`) and the organisation id; Coolify reads the namespace `o-<organisation>`
- A resource reads one entry, or every entry of one environment, of a project mount `p-<project>`
- Ids are checked against Resync's grammar before any request, and errors name Resync without the token or a value
- Only a Resync server token is accepted (exactly one server policy, read-only, one environment or one entry), on save and on every deployment; a link to an environment the token does not read fails before any read
- The token's expiry is shown on the token list and in every deployment log, flagged in its last 7 days
