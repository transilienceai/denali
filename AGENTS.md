# Denali contributor and agent contract

These instructions apply to the entire repository. Read
[`docs/architecture/0028-hosted-multi-tenant-runtime.md`](docs/architecture/0028-hosted-multi-tenant-runtime.md)
before changing authentication, tenancy, API routing, persistence, background work, deployment,
or provider onboarding. Read
[`docs/development/hosted-dev-environment.md`](docs/development/hosted-dev-environment.md) before
changing or diagnosing the shared Clerk, Vercel, Modal, or Neon development environment.

## Non-negotiable delivery workflow

- Never commit or push directly to `main`. Before editing, fetch `origin` and create a focused
  branch from `origin/main`; agent-created branches use `codex/<short-topic>`.
- Every change reaches `main` through a pull request. Keep commits reviewable, push the feature
  branch, open or update its PR, and wait for required checks. Do not merge the PR unless the user
  explicitly asks for the merge; creating or updating a PR is not permission to merge it.
- Never force-push `main`, delete `main`, bypass a required check, dismiss a review, or weaken a
  repository rule to make a change pass. Fix the change or report the blocker.
- Production deployment is a separate, post-merge operation. A push to `main` automatically starts
  the protected GitHub Actions production workflow for that exact merged SHA. Never deploy backend
  code from a feature branch, dirty worktree, unreviewed commit, or Vercel preview.
- Do not run `scripts/deploy_modal_prod.sh` as an ordinary development step. The script requires
  an explicit production flag and validates its source revision. Local emergency use is allowed
  only from clean, current `main` after the PR is merged and the user explicitly requests it.
- Vercel Preview belongs to `denali-dev`; Vercel Production is produced from merged `main` only.
  A preview result is evidence for a PR, never authorization to deploy Modal production.
- A push to `dev` automatically runs the protected Modal development deployment. Update `dev`
  only with reviewed revisions intended for the shared development environment. For a Secret-only
  change, manually dispatch **Deploy Modal development** from `dev` with its exact current SHA.
- Follow [`CONTRIBUTING.md`](CONTRIBUTING.md) and
  [`docs/development/change-and-release-process.md`](docs/development/change-and-release-process.md)
  for the executable branch, PR, verification, deployment, rollback, and handoff sequence.

## Architecture that must remain true

- The hosted request path is browser -> Vercel -> same-origin `/api/*` rewrite -> Modal FastAPI
  -> Neon PostgreSQL. Do not make the browser call Modal or Neon directly.
- Clerk authenticates people and supplies the active Organization. A Clerk Organization maps to
  one internally generated Denali tenant UUID. Never substitute a Clerk `org_...` string into
  Denali UUID columns.
- Every tenant-owned database read and mutation must be scoped by the resolved Denali tenant UUID.
  Do not accept a tenant ID from a request body, query string, route parameter, callback browser
  session, or client-controlled header.
- The API is the authorization boundary. `org:member` is read-only and `org:admin` may mutate.
  Frontend role checks are presentation only.
- Organization invitations and direct Clerk user creation go through authenticated, admin-only
  FastAPI routes using the server-resolved active Organization. Never accept an Organization ID
  for these operations from the browser. Bulk invitations must remain bounded and return
  per-address outcomes without logging addresses.
- The root redirect, `/healthz`, API documentation, `POST /v1/access-requests` (the signed-out
  page's invitation request, which touches no tenant data), and documented provider callbacks are the
  intentional public routes. New `/v1/*` routes require verified Clerk authentication and an
  active Organization by default unless a reviewed callback protocol supplies equivalent
  one-time authorization.
- PostgreSQL is the durable source of truth. Hosted API containers never run migrations at
  startup; migrations run explicitly through the Modal migration function under the repository's
  PostgreSQL advisory lock.
- Work that must survive a request or container lifetime needs a PostgreSQL job record and a Modal
  worker spawned with only durable identifiers. Do not add new production `BackgroundTasks`,
  `sleep`, process-local locks, or process-local result dictionaries for durable work.
- Connection validation already follows the durable job pattern. Provider collection endpoints
  currently use API-container background tasks and are a documented migration gap; do not copy
  that implementation into new workflows or describe it as restart-safe.

## Secrets and provider identity

- Vercel may receive public frontend/server configuration, currently
  `VITE_CLERK_PUBLISHABLE_KEY`, `MODAL_API_ORIGIN`, and optional
  `VITE_POSTHOG_PROJECT_TOKEN`/`VITE_POSTHOG_HOST` for anonymous browser analytics.
  The PostHog token must be the public project ingestion token, never a personal API key.
  The approved exception is `DENALI_MODAL_API_PROXY_KEY` and
  `DENALI_MODAL_API_PROXY_SECRET` for the server-side API rewrite only. Keep these
  environment-specific Modal transport credentials out of `VITE_*`, frontend code,
  static assets, response headers, logs and repository files. Clerk remains the
  application authorization boundary. Never disable Modal proxy authentication
  or relax the environment's endpoint policy to recover a deployment.
- Vercel Production uses the Clerk production instance, the `denali-production` Modal app, and
  production Neon. Vercel Preview uses the Clerk development instance, the isolated `denali-dev`
  Modal app, and an isolated Neon `denali-dev` branch/database. Never route a development Clerk
  token to the production Modal verifier or route a preview build to the production database.
- The shared Clerk development instance must use the same custom session claims as production and
  must not add an `aud` claim. Do not add `CLERK_AUDIENCE` to compensate for a shared-instance
  mismatch; reconcile Clerk first, then issue a fresh session token.
- Backend, database, and provider integration secrets belong in Modal Secrets. Never put
  `CLERK_SECRET_KEY`, a database DSN, provider secret, token, or private key in a `VITE_*`
  variable, Vercel build output, logs, fixtures, screenshots, or the repository.
- A password supplied for admin-created Clerk users is transient request material. Forward it to
  Clerk once; never log it, persist it, include it in an API response, job, error detail, or
  telemetry. If Clerk user creation succeeds but Organization membership fails, delete that
  just-created Clerk user as a consistency rollback.
- Browser product analytics may retain anonymous usage metadata only. Do not identify Clerk
  users or Organizations, add tenant/customer identifiers, enable person profiles or session
  replay, or capture customer content. Preserve the event/property and static-route allowlists,
  URL query/hash removal, and text/attribute masking in the analytics implementation. See the
  [product analytics runbook](docs/development/product-analytics.md).
- Modal Secrets contain Denali-operated integration identity and configuration, not one set of
  customer cloud credentials per tenant.
- Tenant cloud access is keyless or installation/consent based: AWS assume-role with external ID,
  Azure tenant consent and selected subscriptions, GCP per-connection principal grants, and
  GitHub App installation plus exact repository selection.
- Persist only tenant-specific identifiers, selected scopes, hashed one-time state, validation
  evidence, and coverage state in Neon. Do not persist customer access keys, service-account JSON,
  OAuth access tokens, GitHub user tokens, setup codes, private keys, or raw source snapshots.
- Provider callbacks must resolve tenant and connection exclusively from verified, expiring,
  one-time state stored before redirect. They must not depend on the browser's currently active
  Organization.

## Change standards

- For every customer-facing feature, follow
  [`docs/development/platform-feature-delivery.md`](docs/development/platform-feature-delivery.md).
  Classify CLI/MCP exposure, update Denali's canonical capability/surface contracts
  and paired Platform adapter/tests/docs, or record why there is no external change.
  Watched runtime changes require a same-PR `docs/platform/changes/<feature>.json`
  declaration. Generic tool discovery is not permission to expose sensitive APIs
  or bypass a required CLI release for new login scopes/typed commands.

- Preserve the `/api` frontend contract and same-origin production callbacks. A new backend route
  normally needs a matching frontend client method, auth/role classification, tenant-scoped
  repository operation, and tests.
- Put SQL changes in a new numbered migration. Never rewrite a migration that may have run in
  Neon. Keep runtime queries compatible with pooled connections and migration work on the direct
  DSN.
- Keep provider validation separate from collection. Healthy means the declared read-only access
  planes were callable; it does not prove that collection ran or that inventory exists.
- Keep observed inventory, findings, issues, activity, detections, and coverage semantically
  separate. Do not manufacture identity or a safety conclusion from missing evidence.
- Use structured identifiers (`tenant_id`, `connection_id`, `job_id`) in operational logs, but
  never tokens, authorization headers, DSNs, secrets, callback codes, or provider payloads.
- Preserve local Compose mode for development. Hosted-only changes must not require Clerk or Modal
  for the local test suite unless the test explicitly covers hosted behavior.
- `DENALI_MODAL_APP_NAME`, `DENALI_MODAL_SECRET_NAME`, and
  `DENALI_MODAL_PROVIDER_SECRET_NAME` are deploy-shell settings. Every function mounts one core
  Secret and one provider Secret so Modal's local and remote dependency graphs are stable. The
  shared-connections pilot also mounts one deployment-scoped configuration object on every
  function, even when its public origin is unset. The
  Shasta Workspace pilot function additionally mounts the fixed-name, environment-local
  `shasta-denali-bridge` Secret; it still needs the provider Secret's Google Workspace operator
  identity. This additional dependency must be declared identically in both the deploy process and
  the remote worker's module import. Hosted preview has its own disabled-marker bridge Secret,
  not the production binding, and cannot collect the production source.
  Integration Secrets must not duplicate or override core Clerk/Neon keys.

## Required verification

Run the checks proportional to the change, and run all of them before claiming a hosted release is
ready:

```bash
pytest
ruff check .
npm --prefix web ci
npm --prefix web run build
```

For persistence or tenancy changes, also run the PostgreSQL integration suite with
`DENALI_TEST_DSN`. Authentication changes require invalid/expired token, authorized-party,
pending-session, missing-organization, admin/member, organization-switching, and cross-tenant
tests. Durable worker changes require duplicate dispatch, retry, timeout, worker failure, stale
lease, and API-container replacement tests.

Do not declare provider onboarding complete from mocks or a healthy connection badge. Record a
hosted create -> setup/callback -> validate -> disable -> delete pass for each enabled provider,
and test collection separately when collection is in scope.
