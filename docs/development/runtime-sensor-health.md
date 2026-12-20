# Runtime sensor health and coverage

REG-006 exposes a tenant-scoped, read-only health snapshot at
`GET /v1/runtime-evidence/health`. The browser calls the route through the existing same-origin
`/api` proxy with a verified Clerk session and active Organization. The API resolves the Denali
tenant UUID; no tenant or Organization identifier is accepted from the request.

The snapshot is operational truth, not a safety score. It keeps four questions separate:

1. **Expected and enrolled:** an unexpired one-time enrollment is expected but not enrolled; an
   active sensor is both expected and enrolled. Disabled and deleted sensors remain visible for
   teardown and retained-evidence history but are no longer expected to report.
2. **Reporting health:** `fresh`, `stale`, `silent`, `disabled`, and `deleted` describe source
   liveness only. Freshness is two expected reporting periods with a five-minute minimum. A stale
   or silent source is never displayed as complete coverage.
3. **Continuity and integrity:** sequence high-watermarks, unresolved gap spans, explicit loss,
   exact duplicates, contradictions, source clock skew, sampled signed-ingress rejections, and
   unsupported schema are reported independently. Exact duplicate delivery and ingress rejection
   observations are retained but are not themselves coverage failures. A source timestamp more
   than five minutes ahead of server receipt time records an immutable `clock_skew` order event.
4. **Processing coverage:** the latest exact receipt is linked to its normalization and evaluation
   jobs. Queued, running, missing, failed, partial, and complete states remain distinct. Optional
   behavioral reasoning reports `unsupported`, `unavailable`, `inconclusive`, `abstained`, or
   `failed` without relabeling a fresh source as unhealthy.

## Response contract

The response contains a server-generated `as_of`, aggregate counts, at most 500 retained sensors,
and at most 500 unconsumed enrollment projections. Explicit sensor and enrollment truncation flags
prevent a partial page from being presented as complete tenant coverage. Sensor items contain:

- server-owned sensor identity, environment, source contract, workload binding, epoch, cadence,
  and lifecycle;
- last upload initiation, durable acceptance, and successful normalization timestamps;
- current reporting, source-health, and aggregate coverage states with closed reason codes;
- continuity counters and unresolved gap/sequence totals for the current epoch;
- requested/resolved schema plus bounded rejection metadata;
- sampled signed-ingress rejection count, last closed error code, and a signed-content-mismatch
  observation for body-digest or request-binding failures. Malformed or invalid signatures cannot
  mutate tenant state, and these observations are informational rather than health conclusions;
  and
- exact receipt, normalization-job, and evaluation-job identifiers with bounded states, error
  codes, completion timestamps, lag, evaluation coverage, and behavioral status.

The projection excludes enrollment tokens, public keys, signatures, nonces, object keys, upload
URLs, source payloads, prompts, results, credentials, and arbitrary exception text. `Cache-Control:
no-store` prevents browser or intermediary retention.

MESH-003 Release A makes this common read model tolerant of
`source_contract=agent_beacon` before activation. Such a sensor uses the ordinary reporting,
continuity, processing, and coverage fields; the OTLP-specific projection block remains not
applicable. Upstream Beacon project/schema, observed endpoint-agent and harness versions, mapping
counts, and known-unmapped fields remain evidence on the canonical sensor assertion and activity,
not credentials or a second health authority. Unmapped, unsupported, lost, incomplete, inferred,
or redacted source evidence remains partial coverage.

This reader compatibility does not create a source. Release A has no human API or browser option
for an Agent Beacon enrollment, so a production health row cannot be created through the supported
product path. See [ADR 0048](../architecture/0048-agent-beacon-metadata-profile-and-rollout.md).

## State derivation

`source_health_state` answers whether the sender can currently be trusted to report on cadence.
`pipeline.state` answers whether the latest accepted evidence completed deterministic processing.
`coverage_state` combines those two only for the explicit coverage result:

| Condition | Coverage |
| --- | --- |
| Normalization or evaluation terminal failure | `failed` |
| Latest schema rejection is newer than the latest accepted receipt | `not_supported` |
| Disabled/deleted, silent/stale, missing job, or queued/running work | `unknown` |
| Fresh source with a continuity gap or incomplete reasoner coverage | `partial` |
| Fresh, continuous source and complete evaluation/reasoner chain | `complete` |

Cumulative counters preserve history, while a later successfully accepted receipt can restore the
current schema/reporting state. Sampled authentication observations do not degrade source health
or coverage. Unresolved sequence gaps remain incomplete until exact gap resolution evidence
exists. Contradictions remain in immutable history even when a later clean receipt restores
current reporting health.

## Authorization and delivery

Both `org:member` and `org:admin` may read health. Sensor and enrollment mutations remain
`org:admin` only. The endpoint is intentionally a browser product projection in REG-006; it does
not expose ingestion identity, credentials, or a generic CLI/MCP capability. REG-007 may render
this contract without adding another database read path.

Verification covers unauthenticated rejection, member read/admin mutation separation,
Organization switching, cross-tenant isolation, expected-but-unenrolled sources, silence,
freshness, stale/disabled states, unresolved gaps, clock skew, unsupported schema, informational
signed-ingress observations, normalization/evaluation lag, and incomplete reasoner coverage.

## Browser presentation

The **Sources & coverage** page renders this snapshot as the REG-007 analyst surface. It does not
join or flatten runtime health into the existing provider-collection rows. The browser presents
four independent labels for every enrolled sensor:

- **Reporting** is only the cadence-derived `fresh`, `stale`, `silent`, `disabled`, or `deleted`
  state.
- **Source health** identifies current liveness, continuity, and schema limits. Authentication
  rejection observations remain a separate informational field.
- **Processing** shows the exact normalization, deterministic evaluation, and optional reasoner
  state for the latest accepted receipt.
- **Coverage** is the bounded conclusion from those facts; it is not a safety score.

The page states explicitly that fresh reporting does not prove an agent is safe, make a rule
applicable, or establish that no detection exists. Rule applicability remains on the Detections
page, and detections remain conclusions over retained evidence. The page also exposes expected but
unenrolled sources, unresolved sequence gaps, explicit loss, contradictions, duplicates, clock
skew, unsupported schema, sampled signed-ingress observations, normalization and evaluation lag,
workload binding,
and exact receipt/job identifiers without exposing sensor credentials or source payloads. A
signed content-binding mismatch is labeled as an observed rejected request, not as proven tamper,
and does not place an otherwise complete sensor in the attention queue.

The runtime-health request has an isolated loading and failure boundary. A failure does not hide
provider collection coverage or turn missing health into zero. When a refresh fails after a
successful load, the timestamped prior snapshot remains visible with a warning. Empty and
truncated snapshots are labeled unknown or partial rather than healthy or complete.

Organization administrators can also use this surface to invoke the already reviewed human
control routes. The browser can create a one-time `openshell`, `runtime_sensor`, or `otlp_genai`
enrollment, optionally bind it to an exact existing `ai_workload`, revoke a pending enrollment,
disable an active sensor, and delete a disabled sensor. It deliberately does not offer
`agent_beacon` in MESH-003 Release A. Members receive the same read-only health projection without
mutation controls. The API still resolves Organization, Denali tenant and deployment environment
from the verified session; none of those identifiers is accepted from the form.

The enrollment token appears only in the immediate create response and remains only in component
memory until the operator closes the panel or leaves the page. The UI warns against placing it in
commands, tickets, logs, screenshots or source control. It displays the source-specific enrollment
command separately so the token is entered at the sender's private prompt, never as an argument.
Closing the panel clears the token and it cannot be recovered. Sender private keys remain on the
sender host and never enter the browser or Denali.

The workload picker contains only already retained `ai_workload` assets. Selecting one records the
existing exact server-enforced binding; leaving it blank remains explicitly unresolved. The UI
does not join workloads by name, natural key, label, binary, address or user-provided tenant data.
Disable and delete confirmations state that future ingestion is blocked while immutable evidence,
audit history and key history remain subject to retention policy.
