# Denali Modal workspace migration

Migrate development first, then production, from Modal workspace `transilience`
to `transilience-dev`. Preparation and activation are separate operations. The
existing readiness operator can stage a destination and rehearse a development
drain; only the protected **Migrate Modal workspace** workflow can perform the
reviewed handoff. A successful stage, healthy badge or web build is not a
completed migration.

## Boundaries

Neon databases, Clerk instances, tenant UUIDs, saved connections, exact repository
selections, evidence, durable jobs, callbacks and storage stay authoritative
where they are. This is an execution-owner change, not customer-connection
credential migration. Development retains its isolated Neon database and Clerk
development instance; production retains production Neon and Clerk. No schema
migration is needed for the handoff machinery itself. A cold development source
may need the existing reviewed migrations before its first comparable snapshot.

The browser continues through Vercel's same-origin `/api` path, environment-scoped
Modal proxy authentication and the existing Clerk authorization boundary. Never
relax Modal's endpoint policy. CLI/MCP consumer routing is deferred: no public
capability, scope, typed command or Platform adapter contract changes here.

| Deployment | Modal environment / App | Core named Secret |
| --- | --- | --- |
| Development | `denali-dev` / `denali-dev` | `denali-dev` |
| Production | `denali-prod` / `denali-production` | `custom-secret` |

[`web/deployment/modal-targets.json`](../../web/deployment/modal-targets.json)
binds each workspace to its authenticated workspace ID, exact origin and
credential-variable names. Selecting a different local Modal profile cannot
change that contract. Both source and destination identities are proved before
operator work.

## Prepare without activating

1. Run `scripts/modal_migration_preflight.py`. It checks profile/workspace
   bindings, named Secret presence, protected GitHub credential names, and the
   exact Vercel project, team and development environment. Output contains names
   and states, never values. Metadata operations are bounded to 25 seconds. A
   timeout is unconfirmed, not permission for an immediate retry.
2. Provision only missing restricted destination environments and distinct
   destination ingress/deployment credentials. An operator needs authority to
   create restricted environments; do not substitute unrestricted environments
   or alter existing roles when that authority is absent. Preserve existing
   source credentials and selectors. Never overwrite a bundle or partially
   distributed credential pair; reconcile an uncertain write through metadata.
   `--bootstrap-source-development-ingress` fills absent source-development
   GitHub/Vercel transport fields with explicit source confirmation.
   `--stage-existing-destination-deployment-credentials` explicitly authorizes
   staging the authenticated destination profile's API pair under the new
   protected names, in memory. Neither opt-in changes source production traffic.
3. Transfer the four named Secret bundles independently: the environment's core
   Secret, `denali-github-provider`, `denali-platform-modal-proxy`, and
   `shasta-denali-bridge`. Use the encrypted transfer operator after its
   disposable synthetic canary succeeds. Preserve exact key membership, empty
   strings and multiline values. Resume confidentially compares all existing
   destination bundles before creating missing ones; presence is insufficient.
   Never copy runtime-injected Modal credentials.
4. Reconcile development through the normal reviewed main-to-`dev` promotion.
   Never overwrite divergent history or deploy feature code into the shared
   environment. The protected development workflow retains its configured
   standby/active mode; a cold source stays standby until the guarded handoff.
   Set `DENALI_DEVELOPMENT_EXECUTION_MODE=standby` in the protected `denali-dev`
   GitHub environment before its first promotion. Push deployments read that
   variable; explicit workflow-dispatch mode takes precedence. An absent variable
   preserves ordinary active development releases. Production never reads it.
   Only accepted activation changes it to `active`.
5. Run the readiness operator's `stage --apply` from the exact reviewed ref. A
   stopped development source bootstraps in standby; a running source stays
   active. Production staging requires an active source. The narrowly scoped
   old-development schema preparation applies existing migrations under the
   advisory lock without enabling schedulers. Pin the destination to a fresh
   source database fingerprint before its first database connection.
6. Compare private source/destination snapshots against the original pre-stage
   baseline. Stable database, identity or connection differences block staging.
   Evidence may legitimately advance while the source remains active; record
   those differences and require quiescence before activation.
7. An optional readiness-only development drain rehearsal restores the original
   owner through its recovery path. It has no destination-active, App-stop or
   traffic-selector path. Its `cutover` and `rollback` commands remain blocked,
   even with `--apply`; use the separate protected handoff below.

```sh
python scripts/modal_migration_preflight.py --help
python scripts/provision_modal_migration.py --help
python scripts/transfer_modal_migration_secrets.py --help

python scripts/migrate_modal_workspace.py plan \
  --environment development --expected-sha FULL_REVIEWED_DEV_SHA \
  --state-file /private/tmp/denali-dev-migration-state.json

python scripts/migrate_modal_workspace.py stage --apply \
  --environment development --expected-sha FULL_REVIEWED_DEV_SHA \
  --source-app-id VERIFIED_STOPPED_SOURCE_APP_ID \
  --state-file /private/tmp/denali-dev-migration-state.json
```

No secret is a command argument. Sanitized checkpoints are mode `0600`, outside
the repository, and are recovery hints rather than authority; every resumed
phase reinspects live state. Vercel provisioning uses one create-only JSON
object per variable with `upsert=false`. CLI 68 does not correctly encode bulk
stdin arrays on its actual HTTP path, even when generated cURL looks correct.
An acknowledged first field followed by an uncertain second field is partial
staging and must not be blindly retried.

The transfer controller is pinned to Modal SDK `1.6.1` and requires
`cryptography`. It uses public lifecycle/creation APIs and one reviewed private
metadata accessor, `Secret._get_keys(refresh=True)`, because that SDK's public
Secret information omits the stored key manifest. Other SDK versions or changed
metadata stop the transfer. It does not infer membership by subtracting image
defaults, export identity tokens, or use raw private RPCs. The serialized helper
is explicitly named `relay` to match its exact OIDC function-name pin; unnamed
nested functions receive qualified names. Remote refusals retain fixed
categories only, never claim values or raw exceptions. Passing local tests is
not evidence that an actual encrypted canary or bundle copy succeeded.

## Credentials and protected selectors

Keep both workspace deployment API pairs and both environment-specific ingress
pairs available throughout handoff and recovery:

| Purpose | Source names | Destination names |
| --- | --- | --- |
| Modal deployment/API access | `MODAL_TOKEN_ID`, `MODAL_TOKEN_SECRET` | `DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID`, `DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET` |
| Server-only Modal ingress | `DENALI_MODAL_API_PROXY_KEY`, `DENALI_MODAL_API_PROXY_SECRET` | `DENALI_TRANSILIENCE_DEV_API_PROXY_KEY`, `DENALI_TRANSILIENCE_DEV_API_PROXY_SECRET` |

Deployment credentials must prove the actual workspace and permit bounded App,
history, container and Function-stat reads plus the reviewed App deployment/stop
operations in the fixed environment. Ingress pairs are different credentials;
no runtime API token is sent to a browser or used as a proxy token. Vercel's
approved secret exception is limited to the server-side ingress pairs. Keep
all of them out of `VITE_*`, assets, response headers, logs and repository files.

The protected GitHub environment (`denali-dev` or `production`) additionally
needs these handoff-only values:

| Name | Required authority or meaning |
| --- | --- |
| `DENALI_MIGRATION_GITHUB_TOKEN` Secret | Dedicated token for `transilienceai/denali` environment-variable reads/writes. Fine-grained GitHub permission is **Environments: write**, with automatic Metadata read; repository Variables permission is not a substitute. |
| `DENALI_MIGRATION_VERCEL_TOKEN` Secret | Dedicated, sufficiently long-lived authority for the reviewed team and Denali project: own-token metadata, team-policy/project/deployment/alias reads, project policy and selected public environment-variable updates, immutable deployment creation, scoped pending Git-build cancellation and publication/recovery. Required readback and unchanged-value authority checks must pass before maintenance. |
| `DENALI_MIGRATION_VERCEL_PROJECT_ID`, `DENALI_MIGRATION_VERCEL_TEAM_ID` variables | Fixed reviewed IDs; the controller verifies project ownership and the `transilienceai/denali` Git link. |
| `DENALI_ACTIVE_MODAL_WORKSPACE` variable | Current execution owner, initially the source; future normal deployments must follow it. |
| `DENALI_ACTIVE_DATABASE_FINGERPRINT` variable | Verified database identity shared by source and destination, independent of password rotation. |
| `DENALI_DEVELOPMENT_EXECUTION_MODE` variable | Development's original `standby`/`active` mode; successful activation persists `active`. |

Use short-lived credentials and the narrowest supported project/repository
scope. Do not copy broad personal CLI sessions into Actions or reuse connector
GitHub App credentials for administration. GitHub's workflow token remains
read-only for branch, run and acceptance-status metadata; it cannot replace the
separate environment-variable authority. The human acceptance status uses the
initiating person's own authorized GitHub identity, not a bot self-approval.
Vercel CLI token creation requires an appropriate classic token; an OAuth login
cannot silently mint a dedicated project token. Supply any missing credential
through the reviewed secure operator process, never chat, files or argv. The
preflight must also prove that expiry covers the reserved recovery period.

Vercel's existing public `DENALI_MODAL_WORKSPACE` and `MODAL_API_ORIGIN` entries
must have exact isolated scopes: Production, or Preview plus custom `denali-dev`.
A branch-specific override cannot stand in for the whole environment. Preserve
the original values and scopes for recovery; no fallback mixes a workspace's
origin with another workspace's ingress pair.

The outbound `denali-platform-modal-proxy` remains Platform's separate client
credential. Production Shasta retains its additional environment-local bridge
Secret and Workspace operator identity; development retains its disabled marker.
Copy these existing bindings unchanged rather than mounting every bundle on
every function.

Moving workspace changes OIDC subjects. Before provider acceptance, approve
exact destination subjects for Denali's operator AWS role and both independent
GCP federation chains. Retain source trust for recovery. Preserve runtime/reader
identities, customer roles/external IDs, project scopes, Workspace delegation,
GitHub installation selections, storage buckets, prefixes and artifact-signing
access. Neither readiness nor activation adds customer grants or GitHub
permissions. A source healthy badge does not prove destination federation works.

## Protected activation and publication fence

Use **Migrate Modal workspace** on current reviewed `main` for production, or the
reviewed current `dev` promotion for development. Required inputs are the full
`expected_sha`, environment, destination and a fresh `migration_run_id` UUID. The
workflow verifies its own repository/ref/SHA/job identity, clean checkout,
initiating actor and current branch. Local `activate_modal_workspace.py` is
plan-only unless running inside that exact protected workflow. Do not perform
ad hoc local activation, manually bypass ownership proof, cancel its recovery
window or race it with another release.

The workflow serializes handoffs across the Denali Vercel project and shares the
normal environment deployment lock. It first proves actual rollback authority
using unchanged-value selector writes and re-publication of the current immutable
web artifact. Source and destination must match the original database, Clerk,
provider-identity and saved-connection baseline; destination must be a reviewed
never-active standby. Full-table fingerprint feasibility and bounded provider
reads run before draining. The prepared web artifact is built from the exact
reviewed Git SHA without assigning the stable domain.

To prevent a queued Git build from publishing over a handoff or rollback, the
controller temporarily removes **Git** from deployment sources for this Denali
project's relevant environments only: Production, or Preview and custom
`denali-dev`. Inherited scopes derive from the effective team policy. Each
temporary rule subtracts Git from that scope's existing effective allowlist;
it cannot add CLI/REST or another source. If the reviewed CLI/REST path is
already disallowed, the handoff stops instead of granting it. Unrelated project
environments and the team's policy are unchanged.

The exact prior project policy, including an inherited/null value, is retained.
A no-op write/readback proves restoration semantics before freezing. Pending
in-scope Git builds are cancelled at most once per ID; the active web artifact
is never cancelled, and another manual build blocks the transaction. Ready but
unpublished Git artifacts and production alias jobs must settle positively.
Checking the current alias alone is insufficient while a late promotion can
still run. Uncertain writes are not resubmitted or raced by recovery.

Normal success, confirmed rollback and safe preflight failure restore the exact
prior project policy, preserving its inheritance. An outside policy change is
not overwritten. If deployment, publication or execution ownership remains
unresolved, the narrow Git freeze stays in place: restoring it could allow late
unsafe publication. The sanitized receipt retains the original/temporary policy
and the required operator action. An operator must first resolve the recorded
uncertainty, prove one owner and stable routing, then restore the exact original
policy through an approved recovery step.

`publication_frozen` retains `original_vercel_policy`,
`temporary_vercel_policy` and `original_team_policy` immutably in later receipts.
The final policy state is explicit:

| Receipt phase | Meaning |
| --- | --- |
| `source_policy_restored` | Exact prior project policy was read back; `temporary_policy_restored: true`. |
| `source_policy_retained_for_operator` | Git remains frozen because deployment, publication or ownership is unconfirmed; original and temporary policy receipts are retained. |
| `source_policy_restore_requires_operator` | An attempted exact restore is unconfirmed; inspect live policy before another write. |

## Maintenance, read-only acceptance and commit

Preparation occurs before maintenance. The decision window is at most five
minutes from before draining, covering drain, retirement, canary deployment,
publication and the human UI decision. Five further minutes are reserved for
recovery; do not interpret that as five full minutes of UI review. The workflow
prints the actual remaining decision time. The controller bounds its automatic
protocol to the decision plus recovery budget; unresolved state can still
require manual recovery rather than a false promise of restoration by a timer.

1. Fence the source in draining mode (or retain an originally cold development
   standby), wait for all observed Function inputs and backlog to reach zero,
   reconcile the exact expired-runtime manifest described below if present,
   then require no remaining durable blockers and take a quiescent preservation
   snapshot. No expiry is attempted for an empty manifest or a cold standby.
2. Stop the source App. Independently inspect every matching historical App:
   lifecycle must be stopped, containers absent, and every Function's running
   input/backlog count zero. Empty job samples or mode flags alone cannot prove
   this. No target canary/active graph starts before strict source retirement.
3. Start the destination as a fenced **read-only canary**, compare the frozen
   baseline again, and verify direct transport/Clerk boundaries. Publish the
   exact prepared web artifact and positively settle publication to the stable
   same-origin URL. No credentials or provider callbacks are changed.
4. The initiating operator signs in and inspects real retained data: inventory,
   findings, issues, activity, sources/coverage and saved connection detail as
   applicable to an existing authorized organization. Check navigation and
   organization isolation without collection, validation, retry, setup, scope,
   connection, invitation or permission mutations. A shell or health response
   alone is insufficient. The UI announces temporary read-only access; only the
   exact deployment-fence `503` becomes maintenance copy. Its existing Refresh
   rechecks authorization/health without a new polling loop.
5. After that actual UI acceptance, the initiating actor posts a success commit
   status for this exact SHA and transaction context. Old statuses, another
   actor, bot approval, another run UUID or a pre-canary timestamp do not qualify.
   The status is an acceptance receipt, never a substitute for ownership or
   preservation proof.
6. Recompare frozen evidence and ensure non-API inputs remain zero. Persist and
   read back both Vercel future-route selectors and protected GitHub ownership,
   database and development-mode selectors. Only then deploy the target active.
   Durable work and schedules may resume only after this commit point. Verify
   direct and same-origin active health/auth boundaries and restore the source
   publication policy when ownership/publication are confirmed.

The status context is printed by the protected run; `ENVIRONMENT` is `dev` or `prod`:

```text
denali-handoff/ENVIRONMENT/RUN_UUID/FULL_REVIEWED_SHA
```

After inspecting the actual canary UI, using the same GitHub identity that
initiated the workflow:

```sh
gh api --method POST --silent \
  repos/transilienceai/denali/statuses/FULL_REVIEWED_SHA \
  --raw-field state=success \
  --raw-field context=denali-handoff/ENVIRONMENT/RUN_UUID/FULL_REVIEWED_SHA \
  --raw-field description='Read-only Denali UI acceptance completed'
```

## Runtime fences and preservation evidence

| Mode | Application requests / callbacks | Producers and existing work |
| --- | --- | --- |
| Active | Existing Clerk authentication and actual roles | Normal behavior |
| Draining | `503` with bounded retry hint | No new producers; explicitly allowed finite existing work may settle; GitHub continuations stay durably queued |
| Standby | `503` with bounded retry hint | No claims, dispatch, children, schedules or settings publication |
| Canary | Only reviewed authenticated read GETs; callbacks/mutations blocked | All PostgreSQL repository work is read-only; no jobs, lease/status updates, schedules or settings publication; existing tenant mapping lookup only |

Canary does not create a tenant mapping or downgrade/fabricate a Clerk role;
`/v1/context` reports actual role with `can_write: false`. Unknown read routes,
misclassified writes and status reads that would mutate a lease cannot bypass
the PostgreSQL read-only boundary. Existing containers retain their earlier
configuration, which is why strict retirement is required in addition to flags.

Private `migration_readiness_snapshot` and `migration_handoff_snapshot` functions
are unscheduled SDK-only operator surfaces. They verify the pinned database
identity before connecting and use bounded repeatable read-only transactions.
They return schema versions, tenant/connection fingerprints, tenant-table counts,
job IDs/states/leases/checkpoint digests and approved/uncertain write metadata,
never saved settings, raw source, provider payloads, DSNs or secret values.

Handoff fingerprints hash each canonical row **inside PostgreSQL**, sort the
fixed-width row hashes and hash their concatenation, returning only counts and
SHA256 values. Duplicates and original timestamps remain represented without a
primary-key assumption; raw evidence rows do not leave PostgreSQL for hashing.
Budget feasibility is checked before draining. After quiescence the complete
fingerprints, jobs and preserved configuration must match the frozen baseline;
two later equal views of a changed shared database cannot replace the original.

Read-only diagnostics use existing private validation/collection-worker and
Shasta subjects with an explicit diagnostic selector. They do not create a
validation/collection job, record results/evidence, refresh connection health or
mutate customer grants. Bounded checks compare source and destination operator
AWS plus both GCP identity chains, a narrowed existing saved target/scope for
active connections, and production's Shasta read boundary. Source failures and
destination regressions are reported separately: a pre-existing failure is not
silently repaired or called healthy. These stateless reads do not establish full
provider validation, collection completeness or new onboarding acceptance.

The only job-state maintenance is a bounded, server-derived manifest of at most
20 **running AWS AgentCore runtime** jobs whose leases expired at least another
2,700 seconds ago (the worker hard timeout plus grace). The read-only preflight
records exact job/tenant/connection IDs, claim generation, lease timestamp and a
database-native digest of every field except the four permitted terminal fields.
Overflow fails closed; no customer IDs are embedded in code. This is private
operator authority, not tenant membership impersonation or a browser API.

After source draining and zero running/backlogged inputs are independently
proven, the controller invokes one SDK-only source function pinned to the exact
workspace, environment, App, reviewed SHA and database fingerprint. Under a
bounded transaction and dedicated advisory lock it rechecks the exact tenant/
connection relationship, AWS kind, expired running claim and preserved-row hash.
Only `state=failed`, `completed_at`, `lease_expires_at=NULL` and the fixed existing
lease-expired summary may change. Results, checkpoints, cursor data, counters,
call IDs, original timestamps, connection settings and evidence remain intact.
The lock serializes maintenance callers; it cannot replace producer fencing or
the all-Function zero-input proof.

The original preflight and the final frozen job fingerprints intentionally
differ by that explicit terminal maintenance. The manifest and reconciliation
receipt are retained beside both observations; the complete frozen baseline is
taken **after** maintenance. All subsequent standby/canary comparisons still
require exact full-row fingerprints, including original retained timestamps.

Every write attempt is followed by read-only exact-row reconciliation. Lost
acknowledgement never causes another expiry write. After a bounded wait, both
zero execution/backlog and exact rows must be confirmed before continuing or
recovering. An unchanged claim permits safe rollback without retry; conflicting
rows, unavailable metadata or unresolved execution keep the source draining and
the publication fence retained for operator review. This maintenance never
creates, retries, dispatches or claims a job and never invents successful work.

All other expired running jobs still block draining. Queued GitHub quota
continuations retain their availability, attempts and checkpoints. Queued
non-GitHub jobs and approved/uncertain resource writes require normal owner
resolution. Readiness snapshots and the canary remain strictly read-only.

## Recovery and normal releases

Before target active submission, a rejected/missing UI receipt, a changed
baseline or another verified failure enters recovery. The controller first
settles any previously submitted deployment/publication without repeating it,
proves the target still canary/standby, stops it and proves retirement, restores
any changed selectors, redeploys the original owner in its original mode and
republishes the prior immutable web artifact. Cold development may return to
standby. Recovery must pass active/standby ingress and exact policy readback;
otherwise the run records required operator action.

Once target **active deployment has been submitted**, an unacknowledged CLI
result cannot prove that no scheduler/API/job started. The controller does not
kill that graph or automatically reactivate the source. Likewise, a failed
post-activation smoke check requires operator inspection. Retain the publication
freeze while uncertainty remains, settle live deployment/publication state and
durable jobs, and use a separately reviewed reverse handoff when necessary.
Never resolve ambiguity by running a second active owner, killing new work,
clearing leases or reverting applied SQL migrations.

Normal development/production deploy helpers now follow the protected owner
selector and require read-only proof about the opposite workspace. First
activation and every canary require strict stopped/zero-container/zero-input
proof. A routine upgrade of an already verified current owner can coexist only
with a provably never-active standby: complete contiguous standby-only history,
reviewed ancestor SHAs, matching database/runtime fences, no schedules and zero
Function input/backlog counts. Missing history, credentials or metadata blocks
release rather than silently assuming safety.

All deployment producers and history checks use `scripts/modal_deployment_tags.py`.
Tags are `dn-a-FULL_SHA` (active), `dn-s-FULL_SHA` (standby),
`dn-d-FULL_SHA` (draining), or `dn-c-FULL_SHA` (canary). Each is 45 characters,
within Modal's 50-character deployment-tag limit, and retains the entire
40-character reviewed commit SHA. History proof rejects unknown modes, truncated
SHAs and unrecognized tags; shortening a tag never relaxes ownership checks.

## Verification and release evidence

Run full Python, Ruff, frontend install/tests/build and disposable PostgreSQL
gates, including canary read-only transactions, cross-tenant lookup, duplicate
and deferred work, full-row fingerprint changes, late publication, effective
source-policy inheritance/restoration, exact receipt binding and uncertain
activation/recovery tests. Routing changes also need the real Vercel compiler;
a local Vite build alone is insufficient.

Code, local tests and a prepared artifact are not hosted acceptance. Retain the
protected workflow URL, immutable reviewed SHA, run UUID, initiating actor,
source/destination proofs, before/frozen/after comparisons, stateless diagnostic
results, real UI acceptance status, positive publication settlement, selector
readback, final health checks and policy restoration state. Sanitized workflow
artifacts are retained for seven days. Record manual follow-up explicitly when
any operation remains uncertain; never declare a migration complete from a
successful deploy alone. Existing connections and provider permissions remain
unchanged by this protocol. CLI/MCP routing is a later accepted phase.
