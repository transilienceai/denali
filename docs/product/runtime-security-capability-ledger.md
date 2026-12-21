# AI runtime security capability ledger

Evidence snapshot: 2026-12-21

Production evidence snapshot revision: `24a130d498a89e06325e2f78232966ce57356ca4`

Protected production workflow:
[run 50780603311](https://github.com/transilienceai/denali/actions/runs/50780603311)

This is the claim boundary for the runtime-security roadmap. `Deployed` means the exact merged
implementation reached the protected production environment. It does not mean that the capability
passed its isolated hosted acceptance. Dated acceptance records remain authoritative over this
summary when a conflict exists.

## Phase 0 truth baseline

| ID | State | Repository and deployment evidence | Remaining gate |
| --- | --- | --- | --- |
| P0-001 deterministic Clerk/CI compatibility | `deployed` | [PR 164](https://github.com/transilienceai/denali/pull/164), merge `7c2bc49`, included in production `19fc10b` | No runtime-product acceptance claim; preserve the auth matrix in every release |
| P0-002 capability and PR ledger | `deployed` | [PR 187](https://github.com/transilienceai/denali/pull/187), merge `19fc10b`; [PR 191](https://github.com/transilienceai/denali/pull/191), merge `5d65a85`; [PR 193](https://github.com/transilienceai/denali/pull/193), merge `24a130d`; current snapshot includes protected production [run 50780603311](https://github.com/transilienceai/denali/actions/runs/50780603311) at that exact revision | Keep the ledger current without upgrading deployment to acceptance |
| P0-003 behavioral runtime reasoner | `deployed` | [PR 162](https://github.com/transilienceai/denali/pull/162), merge `8eb1075`, [ADR 0044](../architecture/0044-behavioral-runtime-reasoning.md) | Isolated Eiger shadow calibration and dated hosted acceptance; unavailable, abstained, unsupported, and inconclusive must remain incomplete coverage |
| P0-004 controlled Eiger replay | `deployed` | [PR 153](https://github.com/transilienceai/denali/pull/153), merge `0a774d0`, [operator guide](eiger-controlled-attack-replay.md) | The packaged replay is synthetic/local by design; execute the isolated hosted path without manufacturing provider evidence |
| P0-005 Eiger detect-to-investigate acceptance | `blocked` | [Dated blocker record](eiger-hosted-acceptance-blocker-2026-12-21.md) | Security-validation owner needs an authenticated isolated Eiger Organization/enrollment and dated evidence; Anna, customer systems, HubSpot, Microsoft Graph, and production provider connections remain prohibited targets; review 2026-12-22 UTC |
| P0-006 architecture truth sync | `deployed` | [PR 165](https://github.com/transilienceai/denali/pull/165), merge `059007c` | Continue append-only corrections when later release records change |
| P0-007 external operations gates | `blocked` | [P0 closeout](p0-closeout-2026-09-17.md) | SRE owner must provide Neon backup/alert/restore, Vercel monitoring, remaining Clerk matrix, and incomplete provider lifecycle/retirement evidence; review 2026-12-22 UTC |
| P0-008 product runtime coverage | `deployed` | [PR 176](https://github.com/transilienceai/denali/pull/176), [PR 177](https://github.com/transilienceai/denali/pull/177), and evidence-authority correction [PR 188](https://github.com/transilienceai/denali/pull/188); production `5b0fe37` | Dated hosted source acceptance; source health remains separate from rule applicability and detections |

Phase 0 is not accepted while P0-005 and P0-007 are blocked.

## Hosted evidence gateway

| Package | State | Evidence | Acceptance boundary |
| --- | --- | --- | --- |
| REG-001 threat model and protocol | `deployed` | [PR 169](https://github.com/transilienceai/denali/pull/169), [ADR 0045](../architecture/0045-hosted-runtime-evidence-gateway.md) | Design evidence, not a live-source test |
| REG-002 durable receipt/job schema | `deployed` | [PR 171](https://github.com/transilienceai/denali/pull/171) | PostgreSQL integration evidence; live retention and operations gates remain |
| REG-003 authenticated receive API | `deployed` | [PR 172](https://github.com/transilienceai/denali/pull/172) | Tenant is server-resolved; isolated live identity matrix remains |
| REG-004 durable normalization | `deployed` | [PR 174](https://github.com/transilienceai/denali/pull/174) | Live API/worker replacement proof remains |
| REG-005 durable evaluation chain | `deployed` | [PR 175](https://github.com/transilienceai/denali/pull/175) | Live exactly-once evidence and latency record remain |
| REG-006 health and coverage API | `deployed` | [PR 176](https://github.com/transilienceai/denali/pull/176) | Source-specific hosted evidence remains |
| REG-007 coverage UI | `deployed` | [PR 177](https://github.com/transilienceai/denali/pull/177) | UI presence is not source acceptance |
| REG-008 OpenShell sender | `deployed` | [PR 178](https://github.com/transilienceai/denali/pull/178) | Continuous isolated Eiger sender and positive/negative hosted matrix remain |
| REG-009 process/network sender | `deployed` | [PR 179](https://github.com/transilienceai/denali/pull/179) | Independent Eiger process/network effect and exact-or-unresolved binding remain |
| Runtime sensor administration UI | `deployed` | [PR 180](https://github.com/transilienceai/denali/pull/180) | Admin/member hosted lifecycle and cleanup record remain |

The I1 exit gate remains open until an isolated hosted source proves continuity, replacement,
exactly-once effects, coverage degradation, and exact-or-explicitly-unresolved correlation.

## Interoperable sensor mesh

| ID | State | Evidence | Remaining gate |
| --- | --- | --- | --- |
| MESH-001 metadata-only OTLP profile | `deployed` | [PR 181](https://github.com/transilienceai/denali/pull/181), merge `91d5e14` | Profile only; no live source claim |
| MESH-002 OTLP GenAI receiver | `deployed` | [PR 182](https://github.com/transilienceai/denali/pull/182) and [PR 183](https://github.com/transilienceai/denali/pull/183), production merge `b957d96`; [PR 192](https://github.com/transilienceai/denali/pull/192) bounded development negative verifier, production merge `416913e` and protected [run 50777871507](https://github.com/transilienceai/denali/actions/runs/50777871507) | Real isolated Eiger instrumentation plus the complete hosted signed-negative matrix; the development subset is not acceptance |
| MESH-003 Agent Beacon adapter | `deployed` | [PR 184](https://github.com/transilienceai/denali/pull/184), [PR 185](https://github.com/transilienceai/denali/pull/185), and the [activation deployment record](agent-beacon-activation-deployment-2026-12-21.md); included in production `19fc10b`. The [bounded development negative verifier](../development/agent-beacon-negative-verifier.md) is a development-only tool; repository presence or deployment is not hosted evidence. | Full ADR 0048 isolated Eiger positive/negative matrix; the verifier is not hosted evidence and no source is called accepted yet |
| MESH-004 Tetragon mapping/reference deployment | `planned` | [ADR 0043](../architecture/0043-runtime-sensors-and-governed-skills.md) names the sensor boundary | Implement after the hosted evidence path has an acceptance record; do not build a kernel driver |
| MESH-005 exact workload binding | `planned` | Existing exact/inferred/unresolved evidence model | Requires MESH-004 and one supported Eiger workload identity |
| MESH-006 independent-evidence detections | `planned` | Existing deterministic runtime rules and coverage model | Requires exact-or-unresolved binding and positive/negative replay |

I2 is not accepted. OTLP and Agent Beacon are deployed adapters; neither has completed its hosted
source acceptance. Tetragon, workload binding, and independent-evidence replay remain ordered next.

## Open pull-request disposition

Open work is not silently treated as shipped:

| PR | Disposition |
| --- | --- |
| [194](https://github.com/transilienceai/denali/pull/194) Agent Beacon negative verifier | Development-only verifier under review; not merged or deployed, and no Agent Beacon, Eiger, worker, cleanup, or hosted-acceptance claim is made |
| [145](https://github.com/transilienceai/denali/pull/145) local sales demo ignore | Non-product local-artifact hygiene; no runtime capability claim |
| [89](https://github.com/transilienceai/denali/pull/89) GitHub remediation contract | Design proposal only; ordered behind the converged response-control phase |
| [66](https://github.com/transilienceai/denali/pull/66) final P0 external gates | Operator evidence remains relevant; the stale branch is not proof that those gates passed |

PR 151 was closed without merge on 2026-12-21 and explicitly superseded by PR 188. Its weaker
branch must not be reopened or merged after the replacement review.

PR 127 was closed without merge on 2026-12-21. Its integrity intent is reimplemented by focused
PR 189 from current main and deployed at production revision `5b0fe37`; its stale migration number,
obsolete schema inventory, and incomplete retention framing must not be reused. PR 92 was also
closed without merge as already superseded by
PRs 95 and 97; the remaining connection-job recovery and publication-fencing gaps require new,
focused work from current main.

PR 121 was closed without merge on 2026-12-21 and explicitly superseded by focused PR 190 from
current main. Its older implementation must not be reopened or merged after the replacement review.

PR 190 was merged on 2026-12-21 as `0530b13` and deployed by protected production
[run 50769617340](https://github.com/transilienceai/denali/actions/runs/50769617340). Its connector
validation truth changes are product integrity, not a new runtime-sensor acceptance claim.

PR 192 was merged on 2026-12-21 as `416913e` and deployed by protected production
[run 50777871507](https://github.com/transilienceai/denali/actions/runs/50777871507). The run passed
the exact-current-main guard, full release verification, migration status, configuration readiness,
and direct/same-origin production smoke checks. Its fixed signed-negative verifier remains a
development-only subset and does not make OTLP or Eiger an accepted production source.

PR 193 was merged on 2026-12-21 as `24a130d` and deployed by protected production
[run 50780603311](https://github.com/transilienceai/denali/actions/runs/50780603311). It reconciled
the release ledger to observed production state and made no new capability or hosted-acceptance
claim.

## Next review order

1. Complete P0-005 on isolated Eiger and retain exact evidence or a precise failed gate.
2. Close P0-007 with operator-owned evidence; do not simulate operations acceptance in code.
3. Complete I1 hosted continuity/correlation acceptance for OpenShell and process/network evidence.
4. Complete the MESH-002 and MESH-003 hosted source matrices.
5. Implement MESH-004 as a Tetragon adapter/reference package, then MESH-005 binding and
   MESH-006 independent-evidence detections.
