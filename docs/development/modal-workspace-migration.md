# Denali Modal workspace migration

This runbook prepares development first, then production, from Modal workspace
`transilience` to `transilience-dev`. It is a readiness release: destination
activation, production draining, traffic cutover and traffic rollback are blocked
by the operator. A successful stage is not a completed migration.

## Boundaries

The database, Clerk instances, tenant UUIDs, saved connections, exact repository
selections, evidence, durable jobs, callbacks and storage remain authoritative
where they are. No credential migration between customer connections occurs.
Development retains its isolated Neon database and Clerk development instance;
production retains production Neon and Clerk. No schema migration is needed for
the migration machinery itself. A cold development source may need the existing
reviewed migrations before its first comparable snapshot.

The browser still calls Vercel's same-origin `/api` path. Modal ingress requires
its environment-scoped transport credential, followed by the existing Clerk
authorization boundary. Do not relax Modal's workspace endpoint policy. CLI/MCP
consumer routing is deferred; this release makes no public capability, scope or
Platform adapter change.

| Deployment | Modal environment / App | Core named Secret |
| --- | --- | --- |
| Development | `denali-dev` / `denali-dev` | `denali-dev` |
| Production | `denali-prod` / `denali-production` | `custom-secret` |

The checked-in `web/deployment/modal-targets.json` binds both workspace names to
their authenticated workspace IDs, exact origins and credential-variable names.
Changing a local active Modal profile cannot change this contract.

## Operator sequence

1. Run metadata preflight. It verifies both profile/workspace bindings, named
   Secret presence, protected GitHub credential names and the exact Vercel
   project, team and development environment. Output contains names and states,
   never values. Metadata requests are bounded to 25 seconds; a timeout is an
   unconfirmed operation, not permission for an immediate retry.
2. Provision only missing restricted destination environments and stage distinct
   destination ingress/deployment credentials. Retain existing source credentials
   and selectors. Never overwrite an existing bundle or a partially distributed
   credential pair. An uncertain write acknowledgment requires readback before
   another attempt.
   `--bootstrap-source-development-ingress` fills absent source-development
   GitHub/Vercel transport fields only, with explicit source confirmation;
   `--stage-existing-destination-deployment-credentials` explicitly authorizes
   staging the authenticated destination profile's API pair under the new
   protected deployment names, entirely in memory. Neither opt-in changes the
   source production pair or active traffic selectors.
   Vercel writes use the documented single-variable JSON object form, one
   create-only request per name. Vercel CLI 68 parses bulk input arrays but its
   HTTP transport encodes only plain objects; a generated cURL preview does not
   exercise that transport. A successful first field followed by an uncertain
   second field is a partial stage and must be reconciled before retrying.
3. Transfer each of the four reviewed named Secret bundles independently:
   the environment's core Secret, `denali-github-provider`,
   `denali-platform-modal-proxy`, and `shasta-denali-bridge`. Use the explicit
   encrypted transfer operator after its synthetic canary succeeds. Preserve
   exact named-Secret boundaries, empty values and multiline values. A fresh
   source/target confidential comparison is required on resume; presence alone
   does not prove equality. Runtime-injected Modal credentials are never copied.
4. Reconcile reviewed development code through the normal branch/PR process.
   `dev` must contain the migration release before a protected development run.
   Do not overwrite diverged development history or deploy feature code.
   Before promoting a stopped development source, set the protected `denali-dev`
   GitHub environment variable `DENALI_DEVELOPMENT_EXECUTION_MODE=standby`.
   The automatic push deployment then stages without migrations, schedulers or
   provider jobs. Explicit workflow dispatch inputs take precedence; use the
   pinned source-only schema-preparation dispatch after staging. Restore the
   variable to `active` only after the approved ownership/acceptance handoff.
   An absent variable preserves ordinary active development releases. Production
   never reads this development-only selector.
5. From a clean checkout of the exact reviewed ref, run `stage --apply` below.
   This uses only correlated protected workflow dispatches. A stopped development
   source bootstraps in standby; a running source stays active. Production
   requires a live active source and refuses any non-active source deployment.
   The narrowly scoped
   development-only source schema preparation applies existing migrations under
   the advisory lock without starting its schedulers. Obtain a fresh source
   database fingerprint before deploying destination standby.
6. Compare the private source and destination snapshots. A standby destination
   cannot serve application requests, consume callbacks, claim jobs, run cron,
   publish settings or start provider work. Source activity can legitimately
   advance job/evidence counts; these differences are recorded and must settle
   before a later handoff. Stable identity or configuration differences block
   staging. The original pre-stage baseline is retained and compared against both
   later snapshots; comparing two later views of the same changed database is
   insufficient preservation evidence.
7. Optionally run the development drain rehearsal. It blocks new source requests
   and producers, allows bounded existing work to settle, compares the drained
   snapshot, then restores source active in a `finally` path. It reserves fifteen
   minutes for recovery within a maximum two-hour invocation. A timed-out pending
   drain workflow must be resolved before restoring active, so it cannot deploy
   draining later. Production draining is unavailable in this release.
8. Prepare the separate activation change only after these receipts pass. That
   change must prove the old graph is fully stopped before enabling the target,
   select web traffic and future release routing atomically enough for safe
   recovery, and verify authenticated web/provider behavior. This readiness tool
   has no App stop, selector update or destination-active path.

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

Use the command help for exact provisioning/transfer flags. No secret value is a
command argument. Checkpoints are mode `0600`, outside the repository, and contain
only sanitized metadata. They are recovery hints; every resumed phase reinspects
live state. `cutover` and `rollback` fail closed even with `--apply`.

The confidential transfer controller is pinned to Modal SDK `1.6.1`; prepare an
isolated operator environment with that version and `cryptography` before use.
It uses public SDK lifecycle/creation APIs and one reviewed private metadata
accessor, `Secret._get_keys(refresh=True)`, because that version's public Secret
information omits the stored key manifest. It refuses other SDK versions or an
unrecognized metadata shape. It does not infer membership by subtracting image
environment defaults, export runtime identity tokens, or use raw private RPCs.
An unsupported SDK is a stopped transfer, not permission to skip verification.
The serialized helper is explicitly registered as `relay`, matching its exact
OIDC function-name pin; an unnamed nested function has a qualified name in
SDK 1.6.1. Identity checks remain exact. Refusals retain only fixed failure
categories for token parsing, identity, expiry, transfer context, confidential
read or encryption; no claim values or raw remote exceptions enter receipts.

## Credential and provider identity separation

Existing `MODAL_TOKEN_ID/SECRET` and `DENALI_MODAL_API_PROXY_KEY/SECRET` continue
to select the source. Destination GitHub environment credentials use
`DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID/SECRET`; destination server-held ingress
uses `DENALI_TRANSILIENCE_DEV_API_PROXY_KEY/SECRET`. Vercel's nonsecret
`DENALI_MODAL_WORKSPACE` defaults to `transilience`; a target selector requires
the matching exact target origin and credential references, with no fallback.
The previously approved Vercel exception is limited to these server-only Modal
transport credentials. They must never enter `VITE_*`, browser assets or logs.

The outbound `denali-platform-modal-proxy` is a separate client credential used
to reach Platform. Copy it unchanged; it is not Denali's new inbound credential.
The production Shasta bridge retains its extra environment-local Secret and
identity; development retains only its disabled marker. Never replace one with
the other or mount all bundles indiscriminately on every function.

Moving a Modal workspace changes its OIDC identity. Copying named Secrets does
not authorize new AWS/GCP subjects. Before destination provider acceptance,
review the exact additional workspace/function subjects for Denali's operator
AWS role and both GCP federation chains, retaining old trust for recovery.
Preserve customer reader identities, roles, external IDs, project scopes,
Workspace delegation, storage buckets and prefixes. This tooling does not edit
IAM, customer grants or GitHub installation permissions. The old deployment's
healthy badge does not prove target federation works.

## Execution and preservation evidence

Every function imports the same deployment pins on the deploy and worker sides:
workspace, actual Modal environment, App, mode, reviewed revision and source
database fingerprint. The destination pin is mandatory and its private snapshot
checks it before opening a database connection. Deployment helpers verify the
authenticated workspace ID before any Modal operation. Current source pushes
keep their active behavior; staging skips migrations and database probes except
the explicit old-development schema preparation.

| Mode | HTTP application requests / callbacks | New producers | Existing durable work |
| --- | --- | --- | --- |
| Active | Existing auth and role checks | Existing behavior | Existing behavior |
| Draining | `503`, bounded retry hint | Blocked | Existing validation/import and explicitly listed finite collection work may settle; GitHub continuations stay durably queued |
| Standby | `503`, bounded retry hint | Blocked | No claims, dispatch or child execution |

These flags cannot revoke an already-running container's earlier configuration.
Consequently, flags and empty job samples are not proof of exclusive ownership;
the later activation gate must independently prove old App stop and no surviving
work before target activation. No blanket lease clearing, job replay, false
completion or checkpoint reset is permitted.

`migration_readiness_snapshot` is private, unscheduled and available only through
the authenticated Modal operator SDK. It opens a repeatable read-only PostgreSQL
transaction with connection/statement/lock budgets. It returns schema versions,
tenant-mapping and connection-configuration fingerprints, counts of every bounded
tenant-owned table, active durable job IDs/states/leases and hashed checkpoints,
and approved/uncertain resource-write IDs. It exposes no saved settings, raw
source, provider payload, DSN or secret value. Public health returns only the
deployment identity, not this cross-tenant operator snapshot.

Expired running leases still block a drain. Queued GitHub quota continuations can
remain queued with their original availability, attempt count and checkpoint;
queued non-GitHub jobs and ambiguous writes require resolution through their
normal owner workflows. A snapshot never resolves them by changing rows.

## Acceptance and current status

Local negative tests cover workspace/token mismatch, malformed snapshots, wrong
database pins, deferred workers, duplicate delivery, retained queued GitHub work,
drain recovery, uncertain workflow acknowledgment and blocked activation. Full
Python, Ruff, frontend install/tests/build and disposable PostgreSQL gates are
required before release. A Vercel Preview must also compile using its real
deployment compiler; local Vite build alone is insufficient for routing changes.

Preparation code and passing tests are not hosted migration receipts. Record
actual workflow URLs, immutable SHAs, workspace/App IDs, versions, authenticated
health results, snapshot comparisons and timestamps after execution. Until a
later accepted cutover, source production remains the live owner. Existing
connections and provider permissions remain unchanged throughout readiness.
