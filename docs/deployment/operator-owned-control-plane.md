# Operator-owned Denali sandbox and control-plane migration

**Status:** proposed operating model and implementation plan  
**Scope:** Vercel, Modal, Neon, Clerk, AWS, GitHub, DNS, runtime evidence, and the behavioral reasoner  
**Safety boundary:** build a new isolated sandbox first. Do not copy production credentials, data,
provider identities, buckets, or Clerk users into a personal account.

## Executive answer

Denali can be operated without day-to-day dependency on a backend engineering team, but the
current system is not simply "Vercel hosts the database and Modal stores its key."

- **Neon hosts PostgreSQL.** It is Denali's durable source of truth.
- **Vercel serves the React application and performs the same-origin `/api/*` reverse proxy.** It
  does not host PostgreSQL. It holds public web configuration and one server-only Modal transport
  credential pair used by the proxy.
- **Modal runs Denali's backend.** It hosts FastAPI, durable workers, schedulers, runtime-evidence
  processing, provider collection, and the H100-backed behavioral reasoner. Modal Secrets supply
  backend configuration to those functions.
- **Clerk authenticates people and Organizations.** Denali maps a Clerk Organization to its own
  tenant UUID and enforces authorization in FastAPI.
- **AWS S3 holds transient evidence objects.** PostgreSQL retains the normalized durable records.
- **GitHub Actions is the release control plane.** It verifies an exact commit before deploying it.

The fastest safe route is therefore:

1. create a completely isolated **operator-owned sandbox** under accounts controlled by the
   operator;
2. add a reviewed `operator-sandbox` deployment target instead of weakening the existing
   Transilience production fences;
3. validate Eiger, the runtime evidence path, deterministic detections, and the behavioral
   reasoner there; and
4. keep company production in company-owned team accounts, with the operator as an owner and at
   least one additional break-glass administrator.

A personal account is appropriate for a non-customer demo and development sandbox. It should not
be the sole owner of customer production, because departure, billing, account recovery, MFA loss,
and audit access would all become single-person risks.

## Current request path

```mermaid
flowchart LR
    B[Browser] -->|Clerk session| V[Vercel web and /api proxy]
    V -->|Modal transport pair + Clerk session| M[Modal FastAPI]
    M -->|tenant-scoped SQL| N[(Neon PostgreSQL)]
    M -->|durable identifiers only| W[Modal workers and schedulers]
    W --> N
    W -->|presigned evidence objects| S[(Private AWS S3)]
    W -->|typed private method| G[Modal H100 safeguard reasoner]
    C[Clerk Organizations] --> B
    C -->|JWKS and membership checks| M
    A[GitHub Actions] -->|verified exact SHA| V
    A -->|verified exact SHA| M
```

The production browser path must remain:

```text
browser -> Vercel -> same-origin /api/* rewrite -> Modal FastAPI -> Neon PostgreSQL
```

The browser must never receive a database DSN, Clerk secret, provider secret, Modal deployment
token, model token, or customer cloud credential.

## What each service actually does

| Service | Denali responsibility | Configuration held there | Not its responsibility |
| --- | --- | --- | --- |
| Vercel | Builds and serves `web`; rewrites `/api/*` to the reviewed Modal origin; web analytics when enabled | `VITE_CLERK_PUBLISHABLE_KEY`, `MODAL_API_ORIGIN`, server-only `DENALI_MODAL_API_PROXY_KEY` and `DENALI_MODAL_API_PROXY_SECRET`; optional public PostHog values | Database hosting, migrations, backend workers, provider credentials, model inference |
| Modal | FastAPI authorization boundary; validation and collection workers; schedulers; runtime evidence normalization/evaluation/cleanup; behavioral GPU reasoner | Core and provider Modal Secrets; deployment configuration; cached public model weights | Durable relational storage, browser authentication UI |
| Neon | PostgreSQL source of truth; jobs, tenant mappings, inventory, evidence metadata, detections, issues, coverage | Pooled runtime DSN and direct migration DSN, delivered only to Modal | Web hosting, application secrets, raw long-lived evidence archives |
| Clerk | User sessions, Organizations, memberships, admin/member roles, invitations | Clerk application and keys | Denali tenant storage or data authorization by itself |
| AWS | Private S3 evidence/onboarding buckets and Modal OIDC role; customer AWS integrations use assume-role | Bucket policies, IAM/OIDC trust, lifecycle and encryption controls | Denali web/API hosting in the current architecture |
| GitHub | Source, PR checks, protected release environments, exact-SHA deployment | Modal deployment tokens, the dedicated ingress-smoke credential pair, and public deployment variables in protected environments | Application runtime secrets |
| Hugging Face | Public, pinned model artifact distribution | No token is required by the reviewed configuration | Online inference or an external security decision API |

## The behavioral reasoner does not require an external API key

The non-deterministic component uses the public, open-weight
`openai/gpt-oss-safeguard-20b` model at pinned revision
`8a11e17b25c973a24099d4016bf2e17dd7ec1574`.

Modal starts vLLM on an H100 inside a private GPU container. The model is downloaded from the
public Hugging Face repository and cached in environment-specific Modal volumes. On each GPU
container start, Denali generates a random localhost-only vLLM bearer token. That token is neither
an OpenAI API key nor a Hugging Face API key; it is not persisted and never leaves the container.
The durable worker calls the reasoner through a typed private Modal method. There is no public
model endpoint.

The account therefore needs Modal billing and H100 availability, but it does **not** need an
OpenAI API key. A future move to a private/gated model repository would require a Hugging Face
token in Modal, but that is not part of the current reviewed design.

## Recommended ownership model

### Immediate: operator-owned sandbox

Create new, isolated resources owned by the operator:

- a Vercel project connected to the operator-controlled Denali repository;
- a Modal workspace/environment/application;
- a Neon project or isolated branch and database;
- a Clerk development application with an Eiger-only Organization;
- a private S3 runtime-evidence bucket and a narrowly scoped Modal OIDC role;
- a GitHub environment that deploys only the sandbox; and
- an isolated Eiger agent/source that has synthetic credentials and no customer integrations.

Use a `vercel.app` domain initially. A `transilience.cloud` name still requires control of the
company DNS zone and should not block runtime validation.

### Production: operator-controlled, company-owned

Production should remain in Transilience-owned Vercel, Modal, Neon, Clerk, AWS, GitHub, and DNS
accounts. Give the operator owner/admin rights and document a second administrator. Use service
users or protected GitHub environment credentials for deployment rather than a person's ambient
CLI login.

This removes the backend team as a release bottleneck without making a personal mailbox the
company's only recovery path.

| Question | Personal sandbox | Company production |
| --- | --- | --- |
| Customer data allowed | No | Yes, after acceptance and controls |
| Eiger synthetic attacks | Yes | Only separately approved, isolated fixtures |
| Sole personal ownership | Acceptable temporarily | Not acceptable |
| Stable company domain required | No | Yes |
| Protected PR and exact-SHA deployment | Yes | Yes |
| Second administrator | Recommended | Required |
| Copy existing production secrets | Never | Rotate or transfer through each provider's control plane |

## Why a credential copy will not work today

The repository intentionally fails closed around the existing Transilience control plane. The
following contracts are pinned in code:

- `web/deployment/modal-targets.json` contains only the `transilience` workspace and exact Modal
  and web origins.
- `scripts/modal_deployment_targets.py` accepts only that workspace.
- `scripts/deploy_modal_dev.sh` and `scripts/deploy_modal_prod.sh` reject any other workspace.
- `scripts/prove_modal_deployment_owner.py` proves that the active deployment belongs to the
  reviewed workspace.
- `src/denali/deployment_execution.py` accepts only the current workspace, Modal environments,
  and application names.
- `web/deployment/api-ingress.mjs` rejects an origin that is absent from the reviewed target
  manifest.
- `.github/workflows/deploy-modal-development.yml` and
  `.github/workflows/deploy-modal-production.yml` select the Transilience deployment target.
- `scripts/deploy_modal_prod.sh` pins the reviewed production runtime-evidence bucket and pilot
  configuration.
- the production Clerk preflight compares the configured backend instance with the reviewed
  public production issuer.

These controls should not be deleted or generalized into arbitrary environment variables. Add a
third, explicit `operator-sandbox` target with its own exact identifiers and tests. Leave the
current development and production targets unchanged.

## Required repository changes for `operator-sandbox`

Implement these changes through a branch and pull request:

1. **Deployment target schema**
   - Add a target whose complete tuple contains workspace ID, Modal environment, Modal app, core
     secret, provider secret, Modal origin, Vercel origin, execution mode, and database identity.
   - Keep the target allowlisted and exact; never accept an arbitrary URL or workspace name from
     a browser request.
   - Prefer a target-specific complete record rather than reusing production record fields.

2. **Execution identity**
   - Extend `DeploymentExecution` with the exact sandbox workspace/environment/app tuple.
   - Preserve database fingerprint verification and `active`/`standby` fences.
   - Keep sandbox jobs and tenant UUIDs isolated from production.

3. **Deployment helpers**
   - Add a dedicated `scripts/deploy_modal_operator_sandbox.sh`, or a typed sandbox mode in a
     shared helper.
   - Require a clean checkout at the exact protected branch SHA.
   - Run configuration status, explicit migrations, database status, deploy, and smoke checks in
     that order.
   - Do not weaken `scripts/deploy_modal_prod.sh` or its explicit production confirmation.

4. **Vercel routing**
   - Add the exact sandbox Modal origin to the target manifest.
   - Make the operator-owned Vercel project select only `operator-sandbox`.
   - Continue replacing client-supplied `Modal-Key`/`Modal-Secret` headers inside Vercel's routing
     layer.
   - Preserve no-store behavior for `/api/*` and the SPA fallback exclusions.

5. **GitHub workflow**
   - Add a protected `operator-sandbox` environment and a sandbox deployment workflow.
   - Run the same Python, PostgreSQL, frontend, and build gates before deployment.
   - Deploy only an exact protected branch tip or explicitly reviewed commit.
   - Store only Modal deployment credentials, the dedicated ingress-smoke credential pair, and
     non-secret deployment variables in GitHub.

6. **Clerk validation**
   - Use a Clerk development application for the sandbox.
   - Add a sandbox-specific issuer/instance preflight rather than reusing or relaxing the
     production issuer comparison.
   - Preserve invalid/expired token, authorized-party, missing-Organization, role, Organization
     switching, and cross-tenant tests.

7. **Tests and documentation**
   - Add target-selection, wrong-origin, wrong-workspace, wrong-database, proxy-header,
     direct-ingress, standby, and exact-SHA rejection tests.
   - Update the hosted development and release runbooks.
   - Keep production tests proving that a sandbox credential or origin is rejected.

## Provisioning checklist by service

### 1. GitHub

- Use the existing operator-controlled mirror or grant the operator administration of the company
  repository.
- Protect the sandbox deployment branch and require the normal `verify` check.
- Create a GitHub environment named `operator-sandbox`.
- Store in that environment:
  - secret `MODAL_TOKEN_ID`;
  - secret `MODAL_TOKEN_SECRET`;
  - secret `DENALI_MODAL_API_PROXY_KEY`;
  - secret `DENALI_MODAL_API_PROXY_SECRET`;
  - variable `DENALI_ACTIVE_DATABASE_FINGERPRINT`;
  - variable `DENALI_RUNTIME_EVIDENCE_BUCKET`; and
  - only the optional, reviewed non-secret feature flags needed by the sandbox.
- Do not store Neon DSNs, Clerk backend keys, provider client secrets, private keys, or customer
  tokens in GitHub Actions.

If the operator-owned GitHub mirror is used, keep it synchronized from reviewed upstream commits.
Do not create a second unreviewed production history.

### 2. Neon

- Create a dedicated project/branch and database, such as `denali-operator-sandbox`.
- Create two roles:
  - a schema-owning migration role; and
  - a least-privilege runtime role with DML and sequence permissions.
- Obtain two TLS DSNs:
  - pooled runtime URL -> `DENALI_DSN`;
  - direct URL -> `DENALI_MIGRATION_DSN`.
- Put both values only in the sandbox core Modal Secret.
- Generate and protect the repository's database identity fingerprint.
- Enable backups/branch restore and exercise a restore before using the sandbox for demos.
- Never reuse the production database, owner role, branch, or DSN.

### 3. Clerk

- Create a Clerk development application.
- Require Organizations and disable unscoped personal-account operation.
- Preserve `org:admin` and `org:member`.
- Create an Eiger-only Organization and sandbox users.
- Add the stable sandbox Vercel origin to allowed origins/authorized parties.
- Put `VITE_CLERK_PUBLISHABLE_KEY` in Vercel.
- Put `CLERK_SECRET_KEY` and `CLERK_AUTHORIZED_PARTIES` in the core Modal Secret.
- Set `DENALI_WEB_URL` and `DENALI_CORS_ORIGINS` to the same stable origin set.
- Do not copy production Clerk users, Organization IDs, sessions, or keys.

### 4. AWS

- Create a dedicated private runtime-evidence bucket.
- Enable Block Public Access, TLS-only access, server-side encryption, object checksums, and a
  short lifecycle backstop.
- Permit only `s3:PutObject`, `s3:GetObject`, and `s3:DeleteObject` on
  `runtime-evidence/v1/*` to the Modal OIDC role.
- Trust Modal OIDC only for the exact sandbox workspace/application identity.
- Put the non-secret role ARN and bucket name into sandbox configuration.
- Use separate onboarding/evidence buckets if AWS, Azure, or GCP onboarding artifacts are in
  scope; do not overload the runtime-evidence bucket.
- Keep Eiger's cloud permissions synthetic and isolated. Do not connect Anna, customer HubSpot,
  Microsoft Graph, or customer AWS resources.

### 5. Modal

- Create the operator workspace and a dedicated environment, for example
  `denali-operator-sandbox`.
- Create the application and two environment-local Secrets:
  - a **core Secret** for Neon, Clerk, web, and Denali runtime configuration;
  - a **provider Secret** for Denali-operated provider identities.
- Create a dedicated Modal proxy credential pair for Vercel. This pair is different from the
  deployment token.
- Configure the Modal OIDC role ARN and runtime-evidence bucket.
- Confirm H100 quota and billing for the behavioral reasoner.
- Let the deployment create environment-specific Hugging Face and vLLM cache volumes.
- Run configuration status before migrations, then migrate explicitly, deploy the exact reviewed
  SHA, and run the direct-ingress smoke checks.

The Modal runtime requires at least the following configuration. The core Secret holds the Neon,
Clerk, and canonical-web values. The public runtime-evidence bucket name is supplied by the
protected deployment environment and carried into Modal's deployment overlay rather than being
treated as a credential.

| Name | Purpose | Secret? | Placement |
| --- | --- | --- | --- |
| `DENALI_DSN` | Neon pooled runtime connection | Yes | Core Modal Secret |
| `DENALI_MIGRATION_DSN` | Neon direct migration connection | Yes, privileged | Core Modal Secret |
| `DENALI_WEB_URL` | Canonical sandbox web URL | No | Core Modal Secret/config |
| `DENALI_CORS_ORIGINS` | Exact controlled origins | No | Core Modal Secret/config |
| `CLERK_SECRET_KEY` | Clerk backend operations and signing-key lookup | Yes | Core Modal Secret |
| `CLERK_AUTHORIZED_PARTIES` | Exact accepted browser origins | No | Core Modal Secret/config |
| `DENALI_MODAL_AWS_ROLE_ARN` | Modal OIDC role for AWS | No | Backend Modal configuration |
| `DENALI_RUNTIME_EVIDENCE_BUCKET` | Private runtime-evidence bucket name | No | Protected GitHub variable -> Modal deployment overlay |

The full production configuration additionally fails closed unless all enabled provider groups
are complete. Depending on scope, these include Denali-operated AWS, Azure, Entra, GCP, Google
Workspace, GitHub App, and Azure Repos identifiers and secrets. They belong in Modal, never in
Vercel or browser variables. Tenant-specific cloud access must remain assume-role,
installation/consent, or workload-identity based; do not store customer access keys or OAuth
tokens.

### 6. Vercel

- Create a new project with `web` as the Root Directory.
- Connect it to the operator-controlled repository.
- Initially use its stable `vercel.app` production alias.
- Set:
  - `VITE_CLERK_PUBLISHABLE_KEY` to the sandbox Clerk publishable key;
  - `MODAL_API_ORIGIN` to the exact sandbox Modal API origin, without a trailing slash;
  - `DENALI_MODAL_API_PROXY_KEY` and `DENALI_MODAL_API_PROXY_SECRET` as server-only values;
  - the reviewed sandbox deployment selector introduced by the code change.
- Do not put DSNs, Clerk secret keys, provider credentials, model tokens, or private keys in
  Vercel.
- Verify `/api/healthz` passes through Vercel and that direct anonymous Modal ingress remains
  rejected.

### 7. DNS

DNS is optional for the first sandbox pass. If a company hostname is desired later:

- add a dedicated name such as `denali-sandbox.transilience.cloud`;
- attach it to the operator-owned Vercel project;
- update Clerk origins and the Modal web/CORS/authorized-party values together; and
- redeploy both tiers before acceptance.

Control of `transilience.cloud` remains a company responsibility. The backend engineering team is
not required if the operator already has DNS administration.

## Minimum stack for Eiger attack validation

The full provider matrix is not required to prove runtime detection. The smallest credible stack
is:

1. operator-owned Vercel project;
2. operator-owned Modal app with API, runtime workers, and H100 reasoner active;
3. isolated Neon database with all migrations;
4. Clerk development application with one Eiger Organization and admin;
5. private runtime-evidence S3 bucket plus Modal OIDC role;
6. one enrolled Eiger source/sensor with a generated keypair; and
7. a synthetic attack fixture containing no customer destinations or credentials.

This validates the complete path:

```text
Eiger evidence
  -> authenticated runtime gateway
  -> private S3 object
  -> durable Neon receipt/job
  -> normalization
  -> deterministic evaluation
  -> metadata-only behavioral reasoner
  -> detection/candidate and coverage in the Denali UI
```

Provider connections can then be added one at a time. A configured or healthy badge is not proof
of collection; each provider needs separate create, callback/setup, validate, collect, disable,
and delete acceptance.

## Deployment and acceptance sequence

### Phase A: inventory without copying secrets

- Record account owners, resource names, public origins, application IDs, bucket names, database
  branch names, and callback URLs.
- Record only secret **names** and rotation owners, never values.
- Decide which integrations are required for Eiger and leave all others disabled.

### Phase B: create isolated resources

- Provision Neon, Clerk, S3/IAM, Modal, Vercel, and the GitHub environment.
- Generate new credentials in each destination account.
- Do not export and re-import old production credentials.

### Phase C: add the reviewed sandbox target

- Implement the repository changes listed above on a focused branch.
- Run `pytest`, `ruff check .`, `npm --prefix web ci`, and `npm --prefix web run build`.
- Merge only after review and required checks.

### Phase D: deploy the exact merged SHA

- Run the protected sandbox deployment workflow.
- Require configuration status before migrations.
- Apply numbered migrations through the Modal migration function.
- Deploy API/workers/reasoner and Vercel from the same reviewed revision.

### Phase E: smoke and security acceptance

- Anonymous direct Modal `/healthz` -> `401`.
- Direct `/healthz` with the dedicated Vercel transport pair -> `200`, ready, and the expected
  workspace/environment/app/revision.
- Vercel `/api/healthz` -> `200` with the same identity.
- `/api/v1/context` without Clerk -> application JSON `401`.
- Valid Eiger admin -> correct internal tenant UUID.
- Member mutation -> `403`; admin mutation -> allowed.
- Organization switching and cross-tenant probes -> no data leakage.
- Database status -> expected migration version and runtime/migration binding.
- Runtime upload -> durable receipt, normalized activities, evaluated rules, and explicit
  coverage.
- Behavioral status -> `configured=true`, pinned model/revision,
  `privacy_mode=metadata_only`, and `autonomous_response_allowed=false`.
- Duplicate worker dispatch -> one durable job; failure/timeout/stale lease -> safe retry or
  explicit incomplete coverage.
- Eiger attack replay -> expected deterministic detections and, where gated, a
  `MODEL-ASSISTED CANDIDATE` linked only to synthetic evidence.
- Stop/unavailable reasoner test -> deterministic evaluation continues and behavioral coverage is
  inconclusive; no detection or response is fabricated.

### Phase F: decide whether to transfer production

After the sandbox passes, choose one of two paths:

- keep company production where it is, grant the operator full owner/release access, and use the
  sandbox for development; or
- perform a separately reviewed company-to-company control-plane migration with canary,
  standby/draining fences, database restore rehearsal, credential rotation, DNS cutover, and
  rollback.

Do not turn the personal sandbox into production merely by attaching the production domain.

## What still requires the backend team or an existing company administrator

No backend engineering implementation is required to create an entirely separate sandbox once
the sandbox target code is merged. An existing administrator is still required for any resource
the operator does not already control:

- `transilienceai/denali` repository rules and GitHub environments;
- the `transilience.cloud` DNS zone;
- ownership transfer of existing Vercel, Modal, Neon, Clerk, or AWS resources;
- company billing and enterprise security settings;
- existing provider applications and customer cloud grants; and
- production data export/restore or credential rotation.

The cleanest way to remove the dependency is to obtain owner/admin access and documented recovery
authority, not to ask engineers to send secret values.

## Can Vercel and Modal be removed entirely?

Yes, but that is a re-platforming project, not an account migration.

| Current service | AWS-centered replacement |
| --- | --- |
| Vercel static site and proxy | S3 + CloudFront, Amplify Hosting, or CloudFront plus an API origin |
| Modal FastAPI | ECS/Fargate or EKS behind ALB/API Gateway |
| Modal durable workers | SQS + ECS/Fargate, Lambda for bounded jobs, or AWS Batch |
| Modal schedules | EventBridge Scheduler |
| Modal H100 vLLM | SageMaker, EKS/EC2 GPU nodes, or AWS Batch GPU |
| Modal Secrets | AWS Secrets Manager and Parameter Store |
| Modal OIDC-to-AWS | Native task roles/service accounts |
| Neon PostgreSQL | RDS PostgreSQL or Aurora PostgreSQL |
| Clerk | Keep Clerk initially; Cognito is a separate identity migration |
| GitHub protected deployment | GitHub Actions OIDC to AWS deployment roles |

An AWS-only version reduces vendors but adds load balancing, queues, autoscaling, GPU capacity,
image lifecycle, patching, observability, database operations, and more complex deployments. The
current Modal value is the API/worker execution model and scale-to-zero H100 inference; the current
Vercel value is simple frontend delivery and a same-origin authenticated proxy.

**Recommendation:** do not re-platform before Eiger validation. First create the isolated
operator-owned sandbox on the existing architecture. Once runtime detection is accepted and
measured, evaluate an AWS consolidation ADR using real cost, latency, reliability, and operational
data.

## Final decision record

- **Do now:** add and provision an isolated operator-owned sandbox.
- **Do not do:** copy production secrets into personal accounts or repoint previews at production.
- **Do not do:** weaken the existing Transilience target allowlists to make personal credentials
  pass.
- **For independence:** make the operator an owner of company control planes and protect releases
  with GitHub environments and exact-SHA checks.
- **For the behavioral model:** no external model API key is needed; Modal GPU capacity and billing
  are needed.
- **Revisit later:** AWS-only re-platforming after the complete Eiger runtime path has hosted
  acceptance evidence.

## Related repository contracts

- [Hosted multi-tenant runtime](../architecture/0028-hosted-multi-tenant-runtime.md)
- [Hosted pilot](hosted-pilot.md)
- [Behavioral runtime reasoner](behavioral-runtime-reasoner.md)
- [Change and release process](../development/change-and-release-process.md)
- [Eiger runtime validation](../product/eiger-runtime-validation-2026-12-21.md)
