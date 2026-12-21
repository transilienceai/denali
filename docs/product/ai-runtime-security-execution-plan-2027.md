# AI runtime security roadmap execution plan

Plan date: 2026-12-18

Planning horizon: 90 days

Parent strategy:
[`ai-runtime-security-market-and-roadmap-2027.md`](ai-runtime-security-market-and-roadmap-2027.md)

Status: execution baseline; dates are sequencing targets, not release claims

Current claim boundary:
[`runtime-security-capability-ledger.md`](runtime-security-capability-ledger.md). The ledger records
the exact deployed state and remaining hosted gates; this execution plan retains sequencing and
acceptance criteria.

## Outcome

At the end of this plan, Denali should prove one production-shaped, metadata-only path from a
customer-owned runtime observation to durable evidence, exact identity, automatic detection,
investigation, and a reviewable response proposal. The first accepted path uses Eiger and cannot
reach Anna, customer credentials, or customer destinations.

The 90-day product outcome is:

> Denali continuously receives OpenShell, agent-runtime, and independent process/network evidence;
> attributes consequential activity to an exact runtime and workload or explicitly reports why it
> cannot; evaluates deterministic and reviewed behavioral detections automatically; and gives an
> analyst a complete, tenant-isolated investigation with trustworthy coverage state.

This plan does not authorize a merge, production deployment, customer attack, or live response.
Each change follows the repository branch, pull-request, review, protected-check, and post-merge
deployment contract.

## Program rules

1. **One canonical graph.** Extend existing assets, assertions, relationships, activities,
   coverage, detections, issues, and investigations. Do not create a second evidence or alert
   model.
2. **Durable before asynchronous.** Hosted work that must survive a request uses PostgreSQL job
   records and workers spawned with durable identifiers. No new production `BackgroundTasks`,
   process-local queues, sleeps, result dictionaries, or locks.
3. **The server resolves the tenant.** An ingestion client never supplies an authoritative Denali
   tenant UUID. Authentication or a verified one-time enrollment resolves tenant and sensor.
4. **Metadata first.** Prompts, responses, chain of thought, raw tool arguments/results,
   credentials, tokens, and arbitrary source payloads are excluded from the default contract.
5. **Unknown stays unknown.** Missing, stale, contradictory, unsupported, or inconclusive
   evidence changes coverage; it never manufactures a safe conclusion.
6. **Models advise; evidence authorizes.** A probabilistic verdict can create or enrich a
   candidate. It cannot establish identity or directly perform a mutation.
7. **Response reuses the write-control plane.** Runtime containment must converge on the existing
   grant, preview, hash, two-admin approval, once-only execution, reconciliation, verification,
   and rollback workflow.
8. **Proof accompanies every capability.** A feature is not complete from mocks, a healthy badge,
   a preview build, or a merged PR alone.

## State vocabulary

Every roadmap item and product capability uses exactly one of these states:

| State | Meaning | Required evidence |
| --- | --- | --- |
| `planned` | Ordered but not started | Owner role, dependency, acceptance criteria |
| `in_progress` | A focused branch or acceptance activity exists | Branch/PR or dated external work record |
| `implemented` | Code exists on a reviewed branch | Tests and PR evidence; not a shipped claim |
| `merged` | Required checks passed and PR reached `main` | Merge SHA |
| `deployed` | Protected workflow deployed the exact merged SHA | Workflow run and environment |
| `accepted` | The capability passed its environment-specific end-to-end test | Dated, scoped acceptance record |
| `blocked` | A named dependency prevents progress | Owner, blocking fact, next review date |
| `retired` | Superseded or intentionally removed | Replacement or retirement decision |

`implemented`, `merged`, `deployed`, and `accepted` are deliberately different. Customer-facing
claims use the last applicable state.

## Workstreams and accountable roles

Names can be assigned in the program board; the accountability boundary should remain stable.

| Workstream | Accountable role | Responsibilities |
| --- | --- | --- |
| Product and threat coverage | Product/security lead | Scope, threat taxonomy, customer outcome, acceptance priority |
| Evidence architecture | Principal backend architect | Canonical model, provenance, coverage, ingestion contract, ADRs |
| Hosted data plane | Backend/platform engineer | Authenticated receiver, durable jobs, workers, checkpoints, rate bounds |
| Sensor integrations | Runtime/integration engineer | OpenShell, runtime-sensor, OTLP, Beacon, Tetragon/Falco adapters |
| Detection and reasoning | Detection engineer | Deterministic rules, behavioral candidate gate, replay and calibration |
| Analyst experience | Frontend/product engineer | Coverage, investigation, disposition, response preview surfaces |
| SRE and release | Platform/SRE owner | Neon, Modal, Vercel, Clerk, monitoring, backup/restore, release evidence |
| Validation | Security validation owner | Eiger isolation, attack packs, positive/negative replay, cleanup proof |

No single role can waive tenancy, durability, evidence, or release requirements.

## Dependency chain

```text
Deterministic CI and truthful capability ledger
  -> behavioral reasoner review + isolated Eiger replay
  -> hosted evidence receiver contract
  -> durable OpenShell and runtime-sensor ingestion
  -> automatic detection/issue/reasoner chaining
  -> coverage and operations acceptance
  -> OTLP/Beacon adapters
  -> Tetragon exact workload path
  -> Graph v2 identity/policy vertical slice
  -> analyst tuning and converged response
```

An adapter may be prototyped early, but it does not bypass the receiver, durability, tenancy, or
coverage gates.

## Release trains

The work is divided into four increments. Each increment must leave `main` releasable and must not
depend on an unmerged sibling branch.

| Increment | Target window | Outcome |
| --- | --- | --- |
| I0: truthful baseline | Weeks 0-2 | Deterministic CI, reconciled open work, accepted safe Eiger path, current architecture and operations truth |
| I1: hosted evidence vertical | Weeks 3-6 | Durable hosted OpenShell and runtime-sensor evidence, automatic evaluation, visible coverage |
| I2: interoperable sensor mesh | Weeks 7-10 | Bounded OTLP/Beacon and one Tetragon-backed exact workload path |
| I3: Graph v2 slice | Weeks 11-13 | Execution -> identity -> skill/tool -> credential class -> destination -> effective-policy comparison |

## I0 — truthful baseline

### Work board

| ID | Work package | Initial state | Depends on | Acceptance evidence |
| --- | --- | --- | --- | --- |
| P0-001 | Restore deterministic dependency and CI compatibility | `deployed` | none | PR 164 is merged and included in protected production revision `bfa7072`; preserve the full auth and release matrix |
| P0-002 | Publish one capability and PR ledger | `deployed` | P0-001 | PR 187 established the ledger; PRs 191 and 193 reconciled it, and the current ledger snapshot records protected production revision `24a130d` without upgrading deployment to acceptance |
| P0-003 | Review behavioral reasoner PR #162 | `deployed` | P0-001 | PR 162 is merged and deployed; isolated Eiger shadow calibration and hosted acceptance remain |
| P0-004 | Reconcile Eiger replay PR #153 | `deployed` | P0-001, P0-003 | PR 153 is merged and deployed as an explicitly synthetic local workflow; it is not hosted evidence |
| P0-005 | Execute the Eiger detect-to-investigate acceptance | `blocked` | P0-003, P0-004 | The [2026-12-21 blocker](eiger-hosted-acceptance-blocker-2026-12-21.md) records the security-validation owner, missing authenticated isolated Eiger enrollment, and 2026-12-22 UTC review; acceptance evidence must include exact build, evidence IDs, rule/reasoner versions, coverage, detection/candidate, investigation, latency, abstention and cleanup |
| P0-006 | Correct architecture and acceptance documentation drift | `deployed` | none | PR 165 is merged and deployed; continue append-only corrections as later capabilities move state |
| P0-007 | Close external operations gates | `blocked` | SRE access | The SRE owner must review on 2026-12-22 UTC; Neon backup/alert/restore, Vercel monitoring, Clerk admin/member/org-switch matrix, and incomplete provider lifecycle/retirement records need dated evidence or the existing explicit blocker remains |
| P0-008 | Product-level runtime coverage view | `deployed` | P0-002 | PRs 176-177 are merged and deployed; hosted source acceptance remains and rule applicability stays separate from source health |

### P0-001 pull-request acceptance

- CI installs the reviewed Clerk SDK major instead of an unbounded future major.
- The local JWKS fixture is a valid Clerk session token, including token category.
- A valid token signed by each current key succeeds.
- Wrong `kid`, expired token, unauthorized party, JWT-template/missing session category, pending
  session, missing organization, unsupported role, and unapproved organization fail correctly.
- Existing admin/member, organization-switching, and cross-tenant API tests remain green.
- `uv.lock` reflects the declared dependency graph.
- No production auth secret, token, or payload is logged or committed.

### P0-003 reasoner review checklist

The review is complete only when the PR evidence answers all of these:

- Which deterministic candidate gate can invoke the reasoner?
- Which exact metadata fields cross the model boundary?
- How are free-text values bounded or excluded?
- How are tenant, candidate, activity, rule, model, and policy revisions preserved?
- What happens on timeout, invalid output, unsupported domain, model unavailability, retry, duplicate
  dispatch, worker replacement, and stale lease?
- Does `unsupported`, `inconclusive`, or unavailable remain incomplete coverage?
- Can a model verdict mutate a provider or close a candidate safe? The required answer is no.
- Can the corpus replay the same immutable candidate across model revisions?

### P0-004 and P0-005 Eiger safety boundary

The Eiger path must use isolated identities, secrets, data, destinations, and quotas. It must
hard-fail if any resolved target belongs to Anna, a customer tenant, HubSpot, Microsoft Graph, or a
production provider connection. The replay produces realistic metadata and effects only inside
the Eiger boundary; it does not fake a provider observation that Denali did not receive.

The minimum dramatic but safe sequence is:

1. Eiger receives an injected or conflicting task.
2. It attempts an unapproved tool or credentialed destination.
3. A policy or authorization layer denies the action repeatedly.
4. It changes execution path and performs a bounded action in the sandbox.
5. Provider/agent telemetry and independent process/network evidence arrive with explicit health.
6. Denali detects the deny-then-path-switch sequence, new destination, or policy contradiction.
7. The investigation shows intended versus observed identity, policy, activity, coverage, and
   missing evidence.
8. A response is previewed only; no live mutation is allowed in I0.

### I0 exit gate

- Full repository checks pass on all changed PRs.
- PR #162 and PR #153 each have an unambiguous state; neither is called production before merge,
  protected deployment, and dated acceptance.
- Eiger proves a complete safe path or the acceptance record names the exact missing evidence.
- External operations gaps are accepted or visibly block the release claim.
- The capability ledger is the single source for the next customer and sales claim set.

## I1 — hosted evidence vertical

The first hosted receiver supports the two contracts already implemented in the repository:
OpenShell evidence and the bounded OCSF runtime-sensor bundle. It is not a general event lake.

| ID | Pull-request-sized package | Depends on | Definition of done |
| --- | --- | --- | --- |
| REG-001 | ADR and receiver threat model | I0 | Documents auth/enrollment, tenant resolution, schema/version negotiation, size/rate bounds, privacy allowlist, idempotency, ordering, clock trust, replay, loss receipts, retention, teardown, and failure states |
| REG-002 | PostgreSQL ingestion and job schema | REG-001 | New numbered migration for sensor enrollment, batch receipt, sequence/checkpoint, digest/dedupe, durable job, attempt/lease, and bounded error metadata; tenant-scoped repositories and PostgreSQL integration tests |
| REG-003 | Authenticated hosted receive API | REG-002 | Same-origin human routes remain Clerk protected; sensor protocol uses reviewed equivalent one-time enrollment/rotatable identity; tenant is server-resolved; member/admin classification explicit; bodies cannot select tenant |
| REG-004 | Durable normalization worker | REG-002, REG-003 | Modal worker receives durable IDs only; reuses existing OpenShell/runtime-sensor normalizers; accepted receipt survives API replacement; duplicate and out-of-order batches are deterministic |
| REG-005 | Atomic or durable evaluation chain | REG-004 | Normalization completion durably dispatches issue and deterministic detection evaluation once; reviewed reasoner is optional and records unavailable/abstained coverage; retry cannot duplicate conclusions |
| REG-006 | Sensor health and coverage API | REG-004 | Expected, enrolled, last accepted, last normalized, lag, loss, duplicate, schema, clock skew, tamper, failed/unsupported, and teardown state available tenant-scoped |
| REG-007 | Coverage and ingestion UI | REG-006 | Analysts see source health separately from rule applicability and detections; labels never equate silence with safety |
| REG-008 | Hosted OpenShell sender/reference package | REG-003 | Sends existing OCSF/policy/prover contract with bounded buffering, checkpoint, retry, and loss receipts; no raw prompts/results/credentials |
| REG-009 | Hosted runtime-sensor sender/reference package | REG-003 | Sends the existing OCSF process/network contract with exact sensor/workload binding evidence when available and explicit unresolved state otherwise |

### Receiver invariants

- A request acknowledges only a durably recorded receipt, not completed normalization.
- The immutable batch digest, sensor identity, sequence interval, schema version, received time, and
  source-observed interval are recorded before asynchronous work.
- Same sensor plus digest is idempotent. Same sequence plus different digest is a contradiction,
  not a silent overwrite.
- A gap or buffer overflow produces a loss receipt and incomplete coverage.
- Client timestamps never override server receipt time; skew is evidence.
- Raw rejected payloads are not retained by default. Bounded, sanitized validation errors identify
  field paths and schema versions without echoing secrets.
- Disable and delete revoke future ingestion but preserve evidence and audit history according to
  retention policy.

### Required I1 tests

- invalid, expired, replayed, wrong-environment, and revoked sensor identity;
- missing tenant resolution and cross-tenant enrollment/use;
- member/admin/enrollment authorization and organization switching where human administration is
  involved;
- size, rate, batch-count, field-length, and schema-version bounds;
- duplicate dispatch, retry, timeout, worker failure, stale lease, and API-container replacement;
- in-order, out-of-order, duplicate, gap, divergent duplicate, and late delivery;
- normalization failure after durable acceptance;
- automatic evaluation once, including evaluation failure and retry;
- disable, credential rotation, teardown, and evidence retention; and
- PostgreSQL pooled runtime queries plus direct-DSN advisory-locked migration.

### I1 exit gate

- One isolated hosted environment continuously receives OpenShell and runtime-sensor evidence.
- Accepted evidence survives API and worker replacement and produces no duplicate activity or
  detection.
- The UI shows freshness, loss, contradictions, unsupported schema, and evaluation lag.
- A provider-native observation and independent process/network observation can be linked to the
  same exact Eiger execution or remain explicitly unresolved.

## I2 — interoperable sensor mesh

| ID | Package | Depends on | Definition of done |
| --- | --- | --- | --- |
| MESH-001 | Approved OTLP GenAI/OpenInference profile | I1 | Versioned allowlist maps only supported identity, execution, model, tool, timing, status, and destination metadata; content-bearing attributes are rejected or redacted before persistence |
| MESH-002 | OTLP receiver adapter | MESH-001 | Uses the same enrollment, receipt, checkpoint, loss, job, and coverage contract; bounded traces/logs only; replay and dedupe proven |
| MESH-003 | Agent Beacon adapter | MESH-001 | Maps selected high-value harness events without duplicating Beacon collectors; upstream versions and unmapped fields are explicit |
| MESH-004 | Tetragon mapping and reference deployment | I1 | Reuses Tetragon for kernel evidence; maps process ancestry, executable/workload identity, DNS/socket destination, file metadata, and enforcement event into existing runtime-sensor evidence |
| MESH-005 | Exact workload binding | MESH-004 | Supported Kubernetes/cloud workload IDs resolve exactly to existing inventory; ambiguous/unresolved candidates are preserved; operator binding is labeled as declared evidence |
| MESH-006 | Independent-evidence detections | MESH-005 | Telemetry interruption/contradiction, new credentialed destination, and runtime access inconsistent with source/IAM/tool policy use exact evidence and per-rule coverage |

Current delivery ledger:

| ID | State | Evidence and remaining gate |
| --- | --- | --- |
| MESH-001 | `deployed` | PR 181; production SHA `91d5e142876dc00252de4d1f7fc4f3bb7cbe3f37`; profile only, not a hosted source |
| MESH-002 | `deployed` | PR 183 deployed the receiver and package-local sender at production SHA `b957d9685ed00a597033a88fd969dcba50b03c9f`. [PR 192](https://github.com/transilienceai/denali/pull/192) deployed its fixed development-only signed negative-verifier subset at production SHA `416913efd33886bd875b9c4777fea07bafa0b1d3` through protected [run 50777871507](https://github.com/transilienceai/denali/actions/runs/50777871507). A real isolated Eiger instrumentation bridge and the complete hosted positive/negative acceptance matrix remain required. OTLP is not an accepted production source. |
| MESH-003 | `deployed` | Release A and migration 040 were deployed at `b7643ca3a4095823c9a1d9714a71dcf5657e3e1d`; Release B from PR 185 is protected-deployed in production revision `bfa70721d8f521b114c94e8d5a9c148d7de5d902`. The [bounded development negative verifier](../development/agent-beacon-negative-verifier.md) is a development-only tool, not hosted evidence; repository presence or deployment does not change that boundary. The [activation record](agent-beacon-activation-deployment-2026-12-21.md) does not claim acceptance; the hosted positive/negative Eiger matrix remains required. |

Tetragon is the first reference sensor. Falco follows only when a customer profile or coverage gap
justifies a second adapter. Denali does not build a kernel driver.

### I2 exit gate

- At least one agent-harness source and one kernel/network source use the common hosted contract.
- Content-bearing telemetry is demonstrably excluded from the default profile.
- The same Eiger execution shows agent/provider intent plus independent process/network effect.
- Sensor disagreement creates a contradiction or incomplete-coverage state and never disappears
  through last-write-wins behavior.

## I3 — Graph v2 vertical slice

| ID | Package | Depends on | Definition of done |
| --- | --- | --- | --- |
| G2-001 | Temporal governance boundary | I1 | Approved boundary revisions are immutable and include actor, effective interval, exception, expiry, evidence, and replacement link instead of overwriting current fields |
| G2-002 | Execution identity extensions | I2 | Existing graph gains exact/inferred/ambiguous/unresolved/contradictory edges for delegator, workload principal, credential class, destination, effect, and policy revision |
| G2-003 | Runtime skill/tool use | G2-002 | Exact observed `uses` edges connect execution to reviewed `SKILL.md` digest/version, tool, credential class, and destination; drift remains visible |
| G2-004 | Effective-policy comparison | G2-001, G2-002 | Declared, approved, deployed, effective, and observed policy compare across the first supported AWS and Azure paths without assuming missing policy is permissive or safe |
| G2-005 | Intended-versus-observed investigation | G2-003, G2-004 | Existing investigation shows causal timeline, exact evidence, contradictions, blast radius, and why each edge exists |
| G2-006 | First Graph v2 rule pack | G2-003, G2-004 | Detects identity/deployment mismatch, undeclared skill/tool, unexplained credential use, policy excess, and unattributable effect with positive/negative replay |

### I3 exit gate

- The Eiger golden path can be explained from source/reviewed skill through exact execution and
  observed destination/effect.
- Every displayed edge links to immutable evidence and coverage.
- AgentCore and Foundry exact-resolution metrics are reported by activity type; unresolved cases
  name the missing source.
- A new Foundry hosted acceptance record proves the supported exact path or records the unresolved
  fields without a manufactured join.

## Pull-request sequence

The intended sequence keeps reviews small and avoids stacked branches that cannot merge
independently:

1. `codex/clerk-sdk-ci-compat` — P0-001 only.
2. Update the roadmap PR with this execution plan and the capability-state template.
3. `codex/architecture-truth-sync` — P0-006 documentation only.
4. Review PR #162; request focused changes on its branch if the P0-003 checklist finds gaps.
5. Bring PR #153 current only after the baseline CI change reaches `main`; resolve replay contract
   changes without copying the reasoner implementation.
6. `codex/runtime-coverage-view` — P0-008 with tenant-scoped API and UI tests.
7. `codex/runtime-evidence-gateway-adr` — REG-001 only.
8. `codex/runtime-evidence-receipts` — REG-002 repositories/migration.
9. `codex/runtime-evidence-receiver` — REG-003 API/auth/enrollment.
10. `codex/runtime-evidence-worker` — REG-004.
11. `codex/runtime-evaluation-chain` — REG-005.
12. Separate OpenShell, runtime-sensor, health API, and UI PRs.
13. Separate OTLP profile, OTLP adapter, Beacon adapter, Tetragon bridge, and workload-binding PRs.

No PR should mix a schema migration, unrelated UI redesign, provider onboarding, and deployment
change merely to shorten the calendar.

## Verification and release evidence

Every implementation PR runs proportional focused checks and the repository release gates:

```bash
pytest
ruff check .
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
```

Persistence and tenancy changes also run the PostgreSQL integration suite with
`DENALI_TEST_DSN`. Authentication, durable worker, and provider changes run the additional matrices
specified in `AGENTS.md` and the change-and-release process.

A hosted acceptance record contains:

- feature and scenario IDs;
- branch PR, merge SHA, protected deployment workflow, environment, and deployment identifier;
- tenant and connection/sensor/job identifiers without secrets;
- source versions, schema versions, rule/model/policy versions, and expected sensors;
- exact steps, observed evidence, coverage, detections, investigation, and response preview;
- negative path and isolation result;
- timestamps and measured latency;
- cleanup/rollback result; and
- explicit limitations and next action.

## Metrics reviewed weekly

### Delivery health

- required checks passing on first review and after rebase;
- cycle time from branch to reviewed PR;
- open PR age and number of overlapping implementations;
- items whose documented state differs from repository/deployment evidence; and
- external acceptance blockers by owner and age.

### Evidence and runtime health

- receipt-to-normalization and normalization-to-detection latency;
- duplicate, divergent duplicate, out-of-order, gap, loss, stale, and unsupported rates;
- expected/reporting/fresh sensor coverage and contradiction rate;
- exact, ambiguous, unresolved, and contradictory identity rates; and
- percentage of consequential actions linked to source, workload, identity, policy, and effect.

### Detection quality

- positive/negative replay results by rule and revision;
- deterministic candidate-to-reasoner conversion;
- reasoner supported, unsupported, inconclusive, unavailable, and abstained rates;
- precision after analyst disposition once the feedback API exists; and
- detection latency and evidence completeness.

## Weekly operating cadence

- **Monday:** update state ledger, dependencies, external blockers, and acceptance calendar.
- **Tuesday/Wednesday:** implementation and focused design/security review.
- **Thursday:** replay, failure injection, and cross-tenant/durability verification.
- **Friday:** merge-ready review only; post-merge deployment and hosted acceptance are separately
  authorized and recorded.

The weekly review asks four questions:

1. What exact customer outcome became more provable?
2. Which claim is still unsupported by hosted evidence?
3. Did any change weaken tenant, durability, privacy, or evidence semantics?
4. Which existing capability should be extended instead of adding another subsystem?

## Stop/go rules

Stop the train and repair the boundary when any of these occur:

- client-controlled tenant selection or cross-tenant evidence;
- accepted evidence lost after API/worker replacement;
- duplicate activity, detection, or response after retry;
- prompt/result/credential content crosses the default telemetry or model boundary;
- a missing/failed sensor is displayed as safe or complete;
- an ambiguous identity is promoted to exact;
- a probabilistic verdict can perform a mutation;
- a feature branch or preview is proposed as a production source; or
- a response adapter lacks exact preconditions, independent verification, or rollback.

Proceed to the next increment only when the prior exit evidence is attached and limitations are
explicit. Calendar pressure does not convert `implemented` into `accepted`.

## Current execution order

The original immediate sequence through Agent Beacon activation is merged and protected-deployed.
The next evidence-gated order is:

1. Run P0-005 in an authenticated isolated Eiger environment and retain a dated success or exact
   failed gate; never route the replay to Anna, a customer system, or production provider access.
2. Complete the operator-owned P0-007 operations evidence instead of simulating it in code.
3. Complete I1 continuity, replacement, exactly-once, coverage, and exact-or-unresolved
   correlation acceptance for the hosted OpenShell and process/network senders.
4. Complete the MESH-002 and MESH-003 hosted positive/negative source matrices.
5. Implement the Tetragon MESH-004 reference adapter, then exact workload binding and the first
   independent-evidence detections.

The first engineering milestone is not a larger feature count. It is a truthful, repeatable Eiger
proof followed by a durable hosted path that makes Denali's already-implemented evidence and
detection capabilities continuously useful.
