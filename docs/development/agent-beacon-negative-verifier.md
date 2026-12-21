# Agent Beacon development negative verifier

Status: bounded development utility. Repository presence or deployment of this verifier does not
mean it has produced hosted evidence, establish MESH-003 hosted acceptance, or make Agent Beacon
an accepted production source.

The `scripts/verify_agent_beacon_negative.py` utility exercises the real client-presigned
Agent Beacon initiation, object upload, and completion path with a fixed signed-negative matrix.
It remains separate from `denali-agent-beacon-sender` so the normal metadata sender gains no
arbitrary archive, payload, route, header, binding, or canary option.

## Claim boundary

The receiver authenticates the sensor and validates signed request bindings, the upload intent,
and the uploaded object's size and digest. It deliberately does not inspect ZIP semantics during
completion. A checksum-valid archive containing an undeclared file is therefore expected to
receive `202 accepted`; the durable worker contract rejects that archive with
`privacy_boundary_violation` and schedules object cleanup.

The sensor protocol has no signed job-status endpoint, so this verifier cannot observe either the
worker result or cleanup. Its evidence must always contain:

```json
{
  "verification_scope": "development_receiver_transport",
  "worker_observed": false,
  "cleanup_observed": false,
  "acceptance_claim": "none"
}
```

A passing verifier result means only that the fixed development receiver transport, binding,
replay, conflict, upload, and response non-echo observations matched this contract. It is not a
privacy, normalization, cleanup, lifecycle, cross-tenant, or exactly-once acceptance result.

## One-shot safety boundary

The verifier must fail before opening a network connection unless all of these are true:

- the loaded identity is an `agent_beacon` sensor;
- the identity origin is loopback HTTP or the exact reviewed
  `https://denali-dev.transilience.cloud` development origin;
- the identity environment is compatible with that destination;
- no production Modal, Denali, or Vercel deployment marker is present;
- `--expected-sensor-id` exactly matches the enrolled identity;
- `--acknowledge DEDICATED-AGENT-BEACON-NEGATIVE-SENSOR` is supplied; and
- the dedicated sender checkpoint is unused: next sequence `1`, highest acknowledged sequence
  `0`, and no queued archive, preparation, or loss state.

The state directory must belong to a newly enrolled, disposable development sensor used only for
this negative run. Never reuse a positive Eiger sender, another runtime-evidence source, a
customer sensor, or any Anna/customer integration. The verifier accepts no tenant, Organization,
source, epoch, destination, request path, upload URL, header, body, archive, sequence, observation
interval, or canary argument. Tenant, environment, source, active key, and epoch remain
server-resolved.

Before its first request, the verifier creates a fixed one-shot marker beneath the owner-private
state directory with exclusive, no-follow creation, mode `0600`, and durable synchronization. It
never removes that marker, including after a partial or failed run, and refuses to run when the
marker already exists. This prevents a disposable sensor from being used repeatedly merely by
choosing another evidence filename.

After enrolling that dedicated sensor with the existing Agent Beacon sender command, invoke the
verifier with an evidence file that is a direct child of the same private state directory:

```bash
python scripts/verify_agent_beacon_negative.py \
  --state-dir /private/path/agent-beacon-negative \
  --expected-sensor-id 00000000-0000-4000-8000-000000000000 \
  --evidence-out /private/path/agent-beacon-negative/evidence.json \
  --acknowledge DEDICATED-AGENT-BEACON-NEGATIVE-SENSOR
```

Replace the example sensor UUID and private path with the disposable development enrollment. The
utility derives every request field from that enrolled identity and its fixed archive; it accepts
no tenant, destination, request-body, or archive override.

## Fixed hostile archive

The verifier builds one small, synthetic, metadata-safe Agent Beacon event with the ordinary
deterministic archive builder. It then adds exactly one undeclared ZIP member, `prompt.txt`, whose
entire content is the fixed non-secret canary:

```text
DENALI_AGENT_BEACON_NEGATIVE_NON_ECHO_V1
```

The resulting archive has exactly `manifest.json`, `events.jsonl`, and `prompt.txt`, and the
implementation must enforce fixed member-count and byte limits. The canary is not a credential,
customer value, prompt, or production datum. It is intentionally uploaded to development
transient object storage. This verifier does not claim that the canary never entered Denali; it
proves only that the canary was not echoed in bounded HTTP responses, verifier output, or the
redacted evidence file.

Archive construction uses the owner-private preparation directory, and the verifier deletes its
local source and archive files after the run. The archive and canary necessarily enter transient
development object storage, and the digest is durable receipt metadata. None of the archive bytes,
canary, archive path or digest, presigned URL or required headers, authorization material, signing
key, signature, nonce, enrollment token, or raw request or response material is copied into
stdout, stderr, or the redacted evidence file. Hosted object deletion remains unobserved by this
utility and must not be inferred from local cleanup.

## Fixed transport matrix

The implementation uses one intent and one object. A successful run eventually completes that
intent, rather than deliberately leaving a staging intent behind.

| Case | Required observation |
| --- | --- |
| Tampered initiation signature | `401 sensor_auth_failed` |
| Expired initiation signature | `401 sensor_auth_failed` |
| Wrong environment binding | `401 sensor_auth_failed` |
| Consistently signed wrong source contract | `401 sensor_auth_failed` |
| Initiation body-digest mismatch | `401 sensor_auth_failed` |
| Valid initiation | `201`, `state=staging`, `replayed=false` |
| Exact initiation and nonce replay | `401 sensor_auth_failed` |
| Completion before object upload, with a fresh nonce | `409 runtime_evidence_upload_unavailable` |
| Fixed archive presigned PUT | bounded `2xx`; normally object-store `200` |
| Correctly signed completion with a changed observation body | `409 runtime_evidence_conflict` |
| Valid completion | `202`, `state=accepted`, `job_state=queued`, `replayed=false` |
| Exact completion and nonce replay | `401 sensor_auth_failed` |
| Exact completion replay with a fresh nonce | `200`, same receipt/job IDs, `replayed=true` |

The final replay may report any closed durable job state because the asynchronous worker can
advance between completion requests. This verifier does not exercise parser-level media-type or
schema errors whose framework-generated response envelope is outside the receiver's fixed
code-only errors.

Every control response must be no larger than 16 KiB, have an exact allowlisted JSON shape, and
carry `Cache-Control: no-store`. The object PUT also has a bounded response body and must not
follow redirects; its required request headers include `Cache-Control: no-store`, but an external
object store is not required to return that response header. The canary is checked before any
response is parsed. The runner stops at the first discrepancy and makes no later request.

## Evidence and output fencing

The one-shot evidence file is a direct child of the owner-private state directory. It is created
with exclusive, no-follow creation, mode `0600`, durable synchronization, and no overwrite. It
contains only bounded run metadata, target class, environment, sensor identifiers, fixed case
names, expected and observed status codes, outcomes, and the claim-boundary fields above. Receipt
and job UUIDs may be retained for later operator correlation; the intent ID must not be retained.

On success, stdout contains only the fixed `agent_beacon_negative_verifier_passed` marker. A
preflight refusal emits one bounded local error code and creates no evidence file. After the
one-shot marker is created, a transport or assertion failure writes partial redacted evidence,
emits only a fixed case name and bounded local error code on stderr, and exits nonzero. Remote
error strings and response bodies are never copied into either output channel or the evidence
file.

## What remains hosted operator evidence

This bounded utility does not prove:

- asynchronous worker rejection of the hostile archive or transient-object cleanup;
- valid normalization, evaluation, or exactly-once committed effects;
- two-Organization or cross-tenant isolation;
- invalid, revoked, rotated, disabled, or deleted identity lifecycle;
- size, record, rate, concurrent-attempt, or deployment-capacity limits;
- API or worker replacement, retry, timeout, failure, duplicate dispatch, or stale-lease recovery;
- supported and unsupported upstream versions and the complete projection/privacy matrix;
- ordering, gaps, loss, late delivery, or divergent duplicates;
- retained history, browser health, coverage, detections, or investigation correlation; or
- absence of the canary from hosted durable stores and operator surfaces.

Those remain controlled hosted acceptance items in
[ADR 0048](../architecture/0048-agent-beacon-metadata-profile-and-rollout.md), the
[hosted sender runbook](agent-beacon-hosted-sender.md), and the
[runtime security capability ledger](../product/runtime-security-capability-ledger.md). A later
operator run must correlate the retained receipt/job identifiers with worker failure and verified
object deletion; this development verifier must still retain `worker_observed: false` and
`cleanup_observed: false` because it did not make those observations itself.
