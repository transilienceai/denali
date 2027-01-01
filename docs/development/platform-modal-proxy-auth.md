# Platform broker Modal authentication

Denali's shared-connection client sends the existing Clerk machine bearer and
an additional Modal proxy token to the reviewed development or production
Platform broker. The proxy token controls transport access; organization
allowlists, tenant mapping, current broker entitlements and provider leases
remain authoritative. Native Denali cloud authentication is unchanged.

The same dedicated pair also protects the existing claims-bound resource-write
lease transport. Its exact receiver, purpose, grant, request digest and reviewer
checks remain unchanged, and this release does not enable remediation actions.

The environment-local Modal Secret `denali-platform-modal-proxy` contains only
`DENALI_PLATFORM_MODAL_PROXY_KEY` and `DENALI_PLATFORM_MODAL_PROXY_SECRET`.
Use a separate token for Denali in each environment. Both fields are required,
must have the Modal `wk-`/`ws-` prefixes, and are never included in Clerk requests,
connection settings, API responses or logs. Missing/invalid pairs fail closed.

The existing shared-origin deployment selection mounts this Secret on the same
runtime function graph as the existing broker identity. A disabled shared
bridge does not require the Secret. Remote module re-import uses the replayed
runtime origin to preserve that graph. The private development probe also
declares this dependency; it is not an acceptance step for this change because
it requests a provider lease and performs a provider read.

Provision the dedicated Secret before deploying a broker-enabled environment.
Deploy and verify the reviewed change in development, then use the normal
protected production workflow from merged main. Preserve every provider flag,
organization allowlist and native Clerk settings enrollment. Verify that direct
anonymous broker requests fail, authorized inventory reads still work, and
cross-organization requests remain denied. Do not queue validation or collection
as transport acceptance. Never recover by disabling Modal authentication.

This is internal transport plumbing. Product receiver contracts, public tools,
CLI scopes and sanitized response shapes do not change. Platform and the MCP
gateway have paired transport changes; customer clients never receive the
server-held Modal credentials.

Provider callback metadata accepts the exact same-environment gateway
(`https://mcp-dev.transilience.cloud` or `https://mcp.transilience.cloud`) with
the original fixed callback path. The fixed legacy broker origin is retained
for a coordinated rollout, while cross-environment or arbitrary hosts remain
rejected. Product final-return URLs and their one-time state checks are unchanged.

## Switch the Platform broker independently of Denali

This changes only Denali's outbound connector and existing resource-lease
transport. Keep Denali's own deployment workspace, ingress, execution mode,
machine identity, provider flags, organization allowlist and data unchanged.
Coordinate separate windows with the Denali release owner. The inbound
Platform-to-Denali results receiver needs its own transport check.

| Protected environment | Public deployment variable | Existing behavior if unset |
| --- | --- | --- |
| `denali-dev` | `DENALI_DEVELOPMENT_SHARED_CONNECTIONS_ORIGIN` | Use the original development broker. |
| `production` | `DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN` | Keep the bridge disabled if the allowlist and dependent flags are also off. An incomplete pilot fails closed. |

1. Keep the running selector and original Secret while releasing compatibility.
   Record the current public origin, deployment revision and rollback workflow.
   Confirm the authorized organization can list existing shared connections.
2. Read the exact HTTPS API origin from the reviewed Platform deployment in
   `transilience-dev`. Verify the workspace, environment, application and API
   function through Modal. Do not derive the destination from the old URL or
   from the synthetic labels in tests. Stop if its format is outside the
   environment-specific validation in `src/denali/platform_broker.py`.
3. In the active Denali Modal environment, provision the separate
   `denali-platform-target-modal-proxy` Secret. Put the exact API origin in
   `DENALI_PLATFORM_TARGET_MODAL_PROXY_ORIGIN` and a fresh, destination-scoped
   Denali outbound pair in `DENALI_PLATFORM_TARGET_MODAL_PROXY_KEY` and
   `DENALI_PLATFORM_TARGET_MODAL_PROXY_SECRET`. Never reuse the source or web
   ingress credential. Do not set any other fields in this Secret.
4. Rehearse in development when it is available. Keep standby intact. For
   production, verify the current pilot org and schedule a separate approved
   window. Finish outstanding setup callbacks and in-flight work before switching.
   Validation and collection leases can run for 45 minutes. Time both protected
   deployments, including rollback, before committing to a maintenance budget.
5. Set the matching protected public variable to the exact API origin, without
   path or trailing slash. Dispatch the protected workflow against the current
   reviewed branch tip. The script checks the workspace and environment host
   pattern. The configuration step checks the independent Secret pin and pair
   before migration. Only the selected proxy Secret mounts. No client follows
   redirects or retries against a different broker.
6. Verify anonymous denial, a signed-in shared connection list for the
   approved org, denied cross-org access, existing native status and gateway
   results. Check callback metadata with fixtures using the selected broker
   or its matching public gateway. Never start a provider operation to verify
   transport. The AWS probe is a separate opt-in development action.
7. On failure, keep new work paused. Restore the previous protected origin,
   dispatch the protected workflow on the reviewed branch tip and repeat the
   read checks. Keep both Secret bundles until the rollback period ends.
   Reconcile any uncertain requests without replaying them.
