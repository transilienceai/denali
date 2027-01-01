# Denali's Modal workspace

Denali runs in the Modal workspace **`transilience-dev`**. It moved there from
`transilience` at the end of 2026. An earlier attempt was cancelled on
2 December 2026; its implementation and reviews remain in Git history
(PRs 134–142).

The workspace name says "dev", but it holds both environments. The Modal
environment separates them, not the workspace:

| Environment | Modal environment / App | Core Secret | API origin | Mode |
| --- | --- | --- | --- | --- |
| Production | `denali-prod` / `denali-production` | `custom-secret` | `https://transilience-dev-denali-prod--denali-production-api.modal.run` | `active` |
| Development | `denali-dev` / `denali-dev` | `denali-dev` | `https://transilience-dev-denali-dev--denali-dev-api.modal.run` | Protected `DENALI_DEVELOPMENT_EXECUTION_MODE`; `standby` when missing |

[`web/deployment/modal-targets.json`](../../web/deployment/modal-targets.json) is
the one public list of these destinations. Release tooling and the Vercel rewrite
read it, and both reject any other workspace, including the former one.

## What a release proves

The protected workflows accept only the exact reviewed branch SHA. Before a
deployment they:

1. authenticate the deployment token and compare its real workspace name and ID;
2. require exactly one deployed App in the selected environment;
3. check that App's runtime identity, Clerk environment and database fingerprint;
4. match its current history tag to the reported revision and mode, and require
   that revision to be an ancestor of the reviewed checkout.

Wrong workspace, ambiguous ownership, malformed metadata or an unreviewed revision
fails closed.

### First deployment into an empty environment

An empty environment has no deployed App to prove, so step 2 refuses. For that one
deployment, set the protected GitHub environment variable
`DENALI_FIRST_DEPLOYMENT_WORKSPACE` to `transilience-dev`, and delete it once the
deployment has passed. It is accepted only while no App is deployed there. The
workspace, reviewed SHA and database fingerprint are still checked, and the
fingerprint is verified again before any migration runs. While it is set, a stopped
App can be deployed again without the proof above, so do not leave it in place.

## Configuration

| Configuration | Where | Use |
| --- | --- | --- |
| `MODAL_TOKEN_ID`, `MODAL_TOKEN_SECRET` | Each protected GitHub environment | Deployment token of `transilience-dev` |
| `DENALI_MODAL_API_PROXY_KEY`, `DENALI_MODAL_API_PROXY_SECRET` | The matching GitHub environment and Vercel target | Separate Modal proxy token for each environment |
| `DENALI_ACTIVE_DATABASE_FINGERPRINT` | Each protected GitHub environment | Database identity pin |
| `DENALI_DEVELOPMENT_EXECUTION_MODE` | GitHub `denali-dev` | `active` or `standby` |
| `MODAL_API_ORIGIN` | Each Vercel target | Must equal the origin above, or the build fails |

`DENALI_ACTIVE_MODAL_WORKSPACE` is obsolete. `DENALI_MODAL_WORKSPACE` in Vercel is
optional; any value except `transilience-dev` fails the build.

## Identities that name the workspace

Modal's identity token carries the workspace ID, so these trust rules must name
`transilience-dev` with the exact Modal environment and App:

- the AWS role in `DENALI_MODAL_AWS_ROLE_ARN`;
- the Google workload identity providers in `DENALI_GCP_WORKLOAD_IDENTITY_PROVIDER`
  and `DENALI_GCP_NATIVE_WORKLOAD_IDENTITY_PROVIDER`, and the service accounts
  behind them.

Customers' own AWS roles and Google grants trust Denali's identities, not Modal, so
a workspace change does not affect them. The Platform gateway calls the API origin
directly and must use the origin above with its own proxy token. See the
[capability receiver](capability-gateway.md).

## Retired tools

`activate_modal_workspace.py`, `migrate_modal_workspace.py`,
`modal_migration_preflight.py`, `provision_modal_migration.py` and
`transfer_modal_migration_secrets.py` refuse to run. `migration_execution_identity`,
`migration_database_identity`, `migration_runtime_safety` and
`migration_readiness_snapshot` keep their names and stay read-only operator
functions: they cannot change a job, a connection or a provider.

## What a workspace change never touches

Neon, Clerk, tenant mappings, connections, provider grants, jobs, checkpoints and
evidence stay where they are. The path remains browser → Vercel same-origin
`/api/*` → proxy-authenticated Modal FastAPI → Neon.
