# Cancelled Modal workspace migration

The move from `transilience` to `transilience-dev` was cancelled on 2 December
2026. **Denali remains in `transilience`.** Do not resume a transfer, handoff,
lease cleanup, destination deployment or CLI/MCP routing change from the earlier
plan. Historical implementation and reviews remain in Git history (PRs 134–142).

## Current release contract

| Environment | Workspace | Modal environment / App | Normal mode |
| --- | --- | --- | --- |
| Production | `transilience` | `denali-prod` / `denali-production` | `active` |
| Development | `transilience` | `denali-dev` / `denali-dev` | Protected configured mode, currently `standby` |

The source development App stays in its existing standby state. This main PR
neither pushes `dev` nor activates development producers. After production is
accepted, a separate reviewed main-to-dev promotion must install the same
source-only release guards while retaining standby. A future decision to
resume ordinary active development requires separate explicit intent and an
approved protected configuration/release operation. Missing development mode
configuration defaults to standby.

The normal protected workflows accept only the exact reviewed branch SHA. Their
workspace is fixed; they cannot select a destination, perform a handoff or enable
canary/draining through dispatch inputs. Production always deploys active.
Development accepts only active or standby from its protected configuration.
Both retain their existing branch guards, complete verification gates,
noncancelling deployment serialization, compact full-SHA tags and post-deploy
transport/application smoke checks.

The source-owner proof authenticates the actual Modal credential's workspace
name and ID before reading App metadata. It requires exactly one deployed source
App in the selected environment, checks its private runtime identity, Clerk
production/development classification and protected database fingerprint, binds
its exact current history tag to the reported revision/mode, and verifies that
revision is an ancestor of the reviewed checkout. Wrong workspace, ambiguous
ownership, malformed metadata or an unreviewed revision fails closed. No
credential for the abandoned destination or an administration PAT is needed.

## Configuration to retain

| Configuration | Use |
| --- | --- |
| `MODAL_TOKEN_ID`, `MODAL_TOKEN_SECRET` | Existing source deployment authentication in each protected GitHub environment |
| `DENALI_MODAL_API_PROXY_KEY`, `DENALI_MODAL_API_PROXY_SECRET` | Existing environment-specific source ingress; server-side Vercel rewrite and protected smoke checks only |
| `DENALI_ACTIVE_DATABASE_FINGERPRINT` | Protected source database identity pin for each environment; continue to retain it |
| `DENALI_DEVELOPMENT_EXECUTION_MODE` | Retain `standby` in the protected development environment until a separately approved change |
| `MODAL_API_ORIGIN` | Existing source URL for the exact Vercel environment |
| Existing public Clerk, analytics and connector feature configuration | Existing application behavior; do not replace it during cleanup |

`DENALI_ACTIVE_MODAL_WORKSPACE` is now obsolete: ordinary workflows pin the
source directly. It can be removed after the cleanup release is accepted.
An existing Vercel `DENALI_MODAL_WORKSPACE=transilience` remains compatible but
is no longer a destination selector; any other value is rejected. The public
routing manifest contains only the source tuple and source ingress references.

Destination `DENALI_TRANSILIENCE_DEV_*` copies and migration administration
`DENALI_MIGRATION_*` credentials/configuration are not normal-release
prerequisites. Resource/credential decommissioning remains an explicit operator
operation with exact receipts and readback, separate from this code change.
Never revoke or remove the source ingress pair, source deployment identity,
source provider federation, core/provider Secrets or shared integration bindings
as part of destination cleanup.

## Retired operator surfaces

The dedicated **Migrate Modal workspace** workflow is removed. These historical
scripts are inert refusal stubs: `activate_modal_workspace.py`,
`migrate_modal_workspace.py`, `modal_migration_preflight.py`,
`provision_modal_migration.py` and `transfer_modal_migration_secrets.py`.
They exit before reading input, credentials, files, environment metadata or
remote resources; even `--apply` cannot run the former operation.

The runtime no longer publishes handoff snapshots, migration provider-probe
manifests, stateless provider-probe selectors or migration job-expiry functions.
Private unscheduled source diagnostics remain under their existing names to
avoid a cosmetic contract change: `migration_execution_identity`,
`migration_database_identity`, `migration_runtime_safety` and
`migration_readiness_snapshot`. They read only identity or bounded preservation
metadata; they cannot expire a lease, create a job, change settings or invoke
providers. They are Modal-operator functions, not browser or public CLI/MCP APIs.

The former migration table-fingerprint, diagnostic and expiry machinery is
retired. Historical SQL migrations remain immutable. General tenant isolation,
durable claims/timeouts, read-only repository behavior, deployment database
pins, active/standby/canary fences and maintenance presentation are retained.

## Data and authorization boundaries

Production keeps its existing Neon database, Clerk production instance, tenant
UUID mappings, saved connection IDs/configuration, provider identities, exact
repository selections, jobs, checkpoints and retained evidence. This code change
does not run validation/collection, fail or retry jobs, alter cloud grants,
change GitHub permissions, disconnect/delete connections or migrate credentials.

The path remains browser → Vercel same-origin `/api/*` → proxy-authenticated Modal
FastAPI → Neon. Clerk remains the application authorization boundary. The
unmerged keyless Vercel health experiment is abandoned; this cleanup adds no
OIDC trust rule, bypass credential or new token-minting permission. Existing
Vercel protection policy is an independent operator concern and is not weakened.
CLI/MCP migration is cancelled along with the destination handoff; existing
Platform receivers and consumer contracts remain unchanged.

## Verification and release

Run complete Python/PostgreSQL, Ruff, frontend tests/install/build, compilation,
shell syntax and Platform delivery gates. Include proof that normal releases need
only source credentials, reject the abandoned workspace, retain the database
pin and preserve development standby. Test that every retired command refuses
without importing Modal or accessing credentials/resources.

Merge only after required checks and review, then use the existing protected
production workflow for the exact merged SHA. Record source identity/revision,
public health and Clerk-boundary smoke results. Then use a separate reviewed
main-to-dev promotion PR so future development releases also stop requiring
removed destination credentials. Keep its protected mode at standby, verify the
reviewed main tree and both histories, and never directly push `dev`, activate
development work, prepare its schema in standby or execute a retired migration
command. A code rollback uses an approved reviewed release;
it must not recreate destination credentials or revive the cancelled workflow.
