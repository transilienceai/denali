# Denali runtime evidence sensor protocol v1

Status: reviewed implementation contract for REG-003 and the MESH-002 Release B receiver and
package-local metadata-recipe sender. This document fixes the interoperable wire format required by
[ADR 0045](0045-hosted-runtime-evidence-gateway.md) and
[ADR 0047](0047-otlp-genai-receiver-rollout.md). The Release B code in this revision is not a
hosted-acceptance claim. A sender must not infer aliases or alternate serialization.

MESH-003 Release A adds dark reader compatibility for the future `agent_beacon` archive contract
under [ADR 0048](0048-agent-beacon-metadata-profile-and-rollout.md). It does not add that value to
the human enrollment writer or browser. The Agent Beacon machine clauses below therefore describe
rolling-deployment compatibility, not a currently reachable hosted source.

The REG-008 OpenShell and REG-009 runtime-sensor implementations reuse one private spool/retry
transport. OTLP GenAI uses the same enrolled identity and durable continuity contract but sends a
tightly bounded Protobuf request for server-side privacy projection instead of a client-created
archive. The source-specific privacy and operating contracts are documented in the
[hosted OpenShell sender](../development/openshell-hosted-sender.md) and
[hosted runtime-sensor sender](../development/runtime-sensor-hosted-sender.md) runbooks. The OTLP
metadata recipe and package-local sender are documented in the
[hosted OTLP GenAI sender](../development/otlp-genai-hosted-sender.md) runbook. None of these
reference implementations makes a hosted-acceptance claim.
The dormant Agent Beacon adapter is documented in the
[hosted Agent Beacon sender](../development/agent-beacon-hosted-sender.md) runbook.

## Trust boundaries

- Human control routes use the ordinary Clerk session and active Organization. Denali resolves the
  internal tenant UUID on the server. Members may list sensors; mutations require an Organization
  admin.
- Sensor routes are exact exceptions to Clerk middleware only. They authenticate with a one-time
  enrollment token or a tenant-bound Ed25519 key. They never accept a tenant, Organization,
  environment, object key, receipt ID, job ID, or server expiry from the sender.
- The supported hosted path is sensor -> Vercel same-origin `/api/*` rewrite -> Modal FastAPI.
  Sensors never receive Modal proxy credentials or database access. The signed route is the
  post-rewrite FastAPI `/v1/*` path, not `/api/v1/*`, Host, Origin, or an absolute URL.
- OpenShell and runtime-sensor archive bytes upload directly to a private S3 bucket using a
  short-lived checksum-, size-, type-, encryption-, and cache-bound PUT. Only their control request
  enters FastAPI. Bounded OTLP bytes enter FastAPI, are projected in memory, and are discarded;
  only the deterministic sanitized ZIP is written to private storage by the server.
- The Agent Beacon compatibility reader uses the same archive transport only after a separate
  activation creates a source-bound enrollment. Release A has no supported path to create that
  identity, so parser and worker support do not make the route reachable for Agent Beacon.

## Version and archive contract

- Authorization scheme: `Denali-Sensor-V1`
- Canonical envelope prefix: `DENALI-SENSOR-REQUEST-V1`
- Outer evidence schema: exact string `1`
- Human enrollment source contract in this release: exact string `openshell`, `runtime_sensor`, or
  `otlp_genai`; `agent_beacon` is deliberately rejected until MESH-003 Release B
- Machine archive and loss compatibility readers also recognize exact string `agent_beacon`, but
  only an already source-bound key could authenticate it
- Initial archive type: exact `application/zip`
- Maximum compressed archive size: 262,144,000 bytes
- Control request content type: exact `application/json`
- Control request body maximum: 16,384 bytes
- OTLP request content type: exact `application/x-protobuf`
- OTLP request body maximum: 4,194,304 bytes
- JSON bodies reject unknown fields. Integers are JSON numbers, not numeric strings.
- Timestamps inside evidence declarations are timezone-aware RFC 3339 values.

`application/gzip` is deliberately not enabled in v1. A gzip media type does not fix whether the
payload is one file, tar+gzip, or another framing, while existing importers consume a directory-like
bundle. A future version must define archive traversal, entry count, expanded-byte and path rules
before enabling another type.

## Enrollment

An admin creates an enrollment with:

`POST /v1/runtime-evidence/enrollments`

```json
{
  "display_name": "Eiger runtime sensor",
  "source_contract": "runtime_sensor",
  "expected_cadence_seconds": 60,
  "workload_asset_id": null,
  "expires_in_seconds": 900
}
```

The response returns a 32-byte unpadded base64url enrollment token exactly once and carries
`Cache-Control: no-store`. Neon stores only its SHA-256 digest. The environment, tenant, creator,
expiry ceiling, and optional exact workload binding are server-owned.

An OTLP sender uses the same route with `source_contract` set to `otlp_genai`. The authenticated
administrator selects that contract; the trace/log request cannot select or override it.

MESH-003 Release A rejects `source_contract=agent_beacon` at this human route with the ordinary
bounded request-validation response. No browser option or supported operator workflow can create
an Agent Beacon enrollment or key. Release B must change that writer explicitly; the wider machine
reader is not permission to infer or synthesize an enrollment.

The sensor generates an Ed25519 key pair locally and exchanges the token once:

`POST /v1/runtime-evidence/sensors/enroll`

```http
Authorization: Denali-Enrollment-V1 <43-character token>
Content-Type: application/json
```

```json
{"public_key":"<43-character unpadded base64url Ed25519 public key>"}
```

Invalid, expired, revoked, and consumed tokens all return the same no-store `401` response. Denali
stores the 32-byte public key and its SHA-256 fingerprint, never the private key.

## Signed authorization

Every signed request uses:

```text
Authorization: Denali-Sensor-V1 <sensor_uuid>.<key_uuid>.<signed_at>.<expires_at>.<nonce>.<signature>
X-Denali-Content-SHA256: <lowercase SHA-256 of the exact HTTP body bytes>
Content-Type: <application/json|application/x-protobuf>
```

- UUIDs are canonical lowercase RFC 4122 text.
- `signed_at` and `expires_at` are ten-digit Unix seconds.
- `nonce` is exactly 32 random bytes encoded as 43-character unpadded canonical base64url.
- `signature` is exactly 64 Ed25519 bytes encoded as 86-character unpadded canonical base64url.
- The body digest is lowercase hexadecimal. The server hashes the raw body before JSON parsing and
  requires an exact match.
- The signature window is at most ten minutes. Server clock skew tolerance is five minutes.
- Signature verification alone does not mutate state. A separate PostgreSQL wire-admission
  transaction revalidates the exact key fingerprint, environment, sensor epoch, and time window,
  then consumes the nonce and increments the request/byte bucket atomically. Exact reuse of an
  admitted nonce fails without another quota charge.

## Canonical signing bytes

The sender signs the following ASCII bytes in exactly this order. Every line uses one LF byte and
the message has a final LF. Values may not contain CR or LF.

```text
DENALI-SENSOR-REQUEST-V1
method=<uppercase HTTP method>
path=<fixed post-rewrite /v1 route>
sensor_id=<canonical UUID>
key_id=<canonical UUID>
environment=<server-assigned enrollment environment>
signed_at=<Unix seconds>
expires_at=<Unix seconds>
nonce=<canonical unpadded base64url>
source_contract=<agent_beacon|openshell|runtime_sensor|otlp_genai>
schema_version=<1|->
sequence_start=<positive decimal|->
sequence_end=<positive decimal|->
content_type=<application/json|application/x-protobuf>
body_sha256=<lowercase SHA-256>
object_sha256=<declared archive SHA-256|->
```

Upload initiation and completion use the declaration's contract, schema, sequence interval, and
archive digest. Loss receipts use `object_sha256=-`. Key rotation uses the enrolled source contract
and `-` for schema, sequence, and object digest. OTLP trace/log requests sign
`source_contract=otlp_genai`, schema `1`, their exact single sequence,
`application/x-protobuf`, and `object_sha256=-`. The request carries no client source field; the
server resolves the enrolled contract and verifies the signature against that value.

`agent_beacon` appears in the canonical grammar so Release A readers can validate future archive
requests consistently during a rolling deployment. It remains unreachable until Release B creates
the matching enrollment server-side. A key enrolled for another source contract cannot sign an
Agent Beacon request.

### Known-answer vector

Private seed (test only):

`0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20`

With sensor `11111111-1111-4111-8111-111111111111`, key
`22222222-2222-4222-8222-222222222222`, signed time `1800000000`, expiry
`1800000300`, nonce bytes `00` through `1f`, path `/v1/runtime-evidence/uploads`, body bytes
`body`, object bytes `object`, sequence `9` through `12`, and environment `denali-prod`, the
signature is:

```text
8c49925126ed85b4365d06ff802148c45b3e0578eb0993d154f41d1846b3bd6d
5a27d13b96b8f9fad72a5abfff0ae2544d6c225cdf7d5b646890b966dc0ba907
```

The line break above is for display only; the signature is one 128-character hexadecimal value.
The executable vector is in `tests/test_runtime_evidence_api.py`.

## OTLP GenAI trace and log intake

The only Release B intake routes are:

- `POST /v1/runtime-evidence/otlp/v1/traces` for an OTLP
  `ExportTraceServiceRequest`; and
- `POST /v1/runtime-evidence/otlp/v1/logs` for an OTLP `ExportLogsServiceRequest`.

They require the signed authorization headers above plus:

```http
Content-Type: application/x-protobuf
X-Denali-Schema-Version: 1
X-Denali-Sequence-Start: <positive decimal>
X-Denali-Sequence-End: <the same positive decimal>
```

Query parameters, content encoding, unsupported signals, alternate content types, a sequence
range, and absent or different schema versions fail closed. Trace and log requests share one
monotonic sensor-epoch sequence; separate per-signal sequence spaces would conceal cross-signal
loss. Request count and byte budgets are atomic PostgreSQL state: at most 120 requests and 64 MiB
per sensor per minute, 1,000 requests and 512 MiB per tenant per minute, and 8,000 requests and
4 GiB for the deployment per minute. Admission uses one database wall-clock decision captured
after the deployment fence, so lock waits cannot charge an old minute or validate expired
authorization. A tenant already at its limit fails before taking that deployment fence. The
receiver permits at most eight active attempts per sensor and 64 per tenant, a two-minute
processing lease, a ten-minute request lifetime, and at most five fenced processing generations.
Each tenant may have at most 32 active OTLP sensors and 32 live pending OTLP enrollments.

Wire admission commits before request replay/projection work, so a fresh-nonce exact-body replay,
invalid Protobuf, attempt-capacity rejection, storage outage, or later transaction failure remains
charged. A request that would exceed a sensor, tenant, or deployment rate budget is rejected before
its nonce or counter is written; admitted-wire counters therefore never exceed their configured
limits. Authenticated rate and capacity rejection observations are sampled at most once per sensor
per minute. These are receiver admission bounds, not coverage or safety conclusions.

After authentication and admission, Denali decodes at most 128 resource groups, 256 scope groups,
and 5,000 records in memory against the exact profile in
[ADR 0046](0046-otlp-genai-metadata-profile.md). It removes content-bearing and unknown fields
before persistence. The raw Protobuf, span name, log body, status text, arbitrary attribute names
and values, and rejected values are neither stored nor logged. Only the deterministic ZIP
containing `manifest.json` and `projection.json` is staged in private storage. One PostgreSQL
transaction then commits the upload, immutable receipt, append-only OTLP projection, ordering
state, and durable normalization job. A successful response acknowledges that commit only; it
does not claim normalization, evaluation, or safety.

An exact retry with a fresh nonce is charged and returns the committed receipt/job once they exist
or reclaims an expired processing lease under a bounded generation fence. Durable request digest,
nonce, rate, concurrency,
sequence, loss, rejection, expiry, disable, rotation, teardown, and object-cleanup state survive
API-container replacement. A reclaimed, rotated, disabled, torn-down, or expired generation loses
database authority immediately. Cleanup that starts before the immutable upload expiry may delete
opportunistically but must requeue and retain the locator. Only a generation that starts at or
after that writer-quiescence horizon may delete, verify absence with a bounded object-store HEAD,
mark cleanup successful, and clear the locator. A valid request containing no records returns
success without an upload,
receipt, job, checkpoint advance, or coverage claim.

Success has an empty `application/x-protobuf` body, `Cache-Control: no-store`, and
`X-Denali-Replayed`. A committed nonempty request also returns `X-Denali-Receipt-Id` and
`X-Denali-Job-Id`. Errors contain only a fixed JSON code and optional bounded `Retry-After`; they
never reflect Protobuf values or identity existence.

## Agent Beacon archive compatibility

The future Agent Beacon source uses the ordinary signed archive initiation, checksum-bound private
PUT, completion, ordering, loss, durable receipt, normalization, evaluation, and cleanup protocol.
Its outer schema is exact string `1`; the deterministic ZIP contains only `manifest.json` and
`events.jsonl`. The inner profile is `denali.agent_beacon.metadata.v1`, and the accepted upstream
event identity is exact Beacon `vendor=beacon`, `product=endpoint-agent`, schema `1.0`.

Projection occurs on the sender host before the archive enters the spool. The archive contains
only reviewed metadata, digests, explicit upstream version provenance, known-unmapped field names,
and bounded unknown/content/redaction counts. It does not contain raw Beacon JSONL, prompts,
responses, messages, command lines or output, tool arguments or results, file paths or diff
content, user or host identity, credentials, or arbitrary field names and values. The hosted
worker independently validates the profile and manifest summaries before publication.

Release A permits readers, constraints, workers, and health projections to understand this shape
but does not permit the administrator to create its enrollment. The upload and loss endpoints must
continue to require an existing active Agent-Beacon-bound key; they do not create, upgrade, or
reinterpret a sensor identity from the request body. See ADR 0048 for activation, acceptance, and
rollback gates.

## Evidence upload

### 1. Initiate

`POST /v1/runtime-evidence/uploads`

```json
{
  "source_contract": "runtime_sensor",
  "schema_version": "1",
  "content_type": "application/zip",
  "expected_bytes": 2048,
  "batch_digest": "<sha256>",
  "sequence_start": 1,
  "sequence_end": 10,
  "observed_started_at": "2026-12-19T18:00:00Z",
  "observed_ended_at": "2026-12-19T18:00:05Z"
}
```

The database derives tenant, sensor epoch, key, schema resolution and object key. A new semantic
declaration returns `201`; an exact retry after response loss returns the original intent and a new
presigned URL with `200`. Changing metadata for the same active digest returns `409`. A retry does
not consume another initiation-rate unit.

The response includes only the intent ID, server expiry, presigned URL and exact required PUT
headers. It never includes a separate object key. Required headers bind:

- `Content-Type`
- `Content-Length`
- `Cache-Control: no-store`
- `x-amz-server-side-encryption: AES256`
- `x-amz-checksum-sha256`

### 2. Upload

The sender PUTs the exact ZIP bytes to the presigned URL with every required header. Multipart or
transformed content is not interchangeable with the declared checksum.

### 3. Complete

`POST /v1/runtime-evidence/uploads/{intent_id}/complete`

The signed body repeats the initiation declaration exactly. Denali loads the intent by sensor/key,
HEADs the private object with checksum mode enabled, and compares provider-observed size and
SHA-256. Only then does one transaction create the immutable receipt and durable queued
normalization job. A new acceptance returns `202`; an exact retry returns the original receipt/job
with `200`, including after the object has been cleaned up. Completion does not claim normalization
or safety.

## Loss receipt

`POST /v1/runtime-evidence/losses`

```json
{
  "source_contract": "runtime_sensor",
  "schema_version": "1",
  "sequence_start": 11,
  "sequence_end": 14,
  "loss_reason": "buffer_overflow"
}
```

The closed reasons are `buffer_overflow`, `local_storage_unavailable`, `policy_filtered`,
`sender_shutdown`, `source_unavailable`, and `telemetry_interrupted`. A loss receipt creates no
archive and no normalization job. Exact replay returns the original receipt. Overlapping or
contradictory evidence remains explicit ordering/coverage truth; missing evidence is never treated
as safe. An OTLP sender reports an unrecoverable local sequence interval through this same route
with `source_contract=otlp_genai`; it does not manufacture an empty trace/log request.
After MESH-003 Release B activation, an Agent Beacon sender uses the same loss route with
`source_contract=agent_beacon`. Release A cannot authenticate that value because it cannot create
the required source-bound enrollment.

## Key rotation and revocation

Sensor rotation uses:

`POST /v1/runtime-evidence/sensors/{sensor_id}/key-rotations`

```json
{"rotation_id":"<stable UUID>","public_key":"<new Ed25519 public key>"}
```

The current key signs the request. Denali supersedes rather than overwrites it, expires staging
intents tied to the old key, and records an immutable rotation. If the database commit succeeds but
the response is lost, the superseded key may authenticate only an exact retry with the same
rotation ID and new-key fingerprint. A changed payload or unrelated route fails. Concurrent
different rotations from the same key have one winner.

Admins may also rotate with `POST /v1/runtime-evidence/sensors/{sensor_id}/keys` and a stable
`Idempotency-Key`, disable ingestion, revoke unused enrollments, or delete a sensor. These human
operations remain tenant-scoped through Clerk. Disable/delete blocks future ingestion immediately,
queues staged-object cleanup, and preserves immutable receipts and key history.

## Error and privacy contract

- Sensor identity failures return only `401 {"code":"sensor_auth_failed"}` with
  `WWW-Authenticate: Denali-Sensor-V1` and `Cache-Control: no-store`.
- Unknown sensor, unknown key, wrong tenant, invalid signature, expired window, and nonce replay do
  not reveal which identifier existed.
- Malformed or invalid signatures cannot write tenant health. A request that has already proved
  key possession may create at most one sampled, closed-code ingress observation per sensor per
  minute; that observation is informational and does not change coverage or source health.
- Invalid bounded control bodies return sanitized `4xx` responses that never echo rejected values.
- Invalid OTLP bodies return only fixed codes; raw Protobuf and decoded rejected values never enter
  logs, errors, PostgreSQL, or object storage.
- Semantic idempotency conflicts return stable `409` codes.
- Storage unavailability returns a generic `503`; bucket, key and presigned URL are never logged.
- Logs may contain tenant, sensor, receipt and job identifiers. They must never contain enrollment
  tokens, authorization headers, signatures, nonces, private keys, raw archives, object keys,
  presigned URLs, prompts, tool results, credentials, or rejected payload values.

REG-003 ends after durable receipt/job creation. REG-004 owns archive normalization, leased worker
execution and cleanup processing. No API-container background task is part of this protocol.
