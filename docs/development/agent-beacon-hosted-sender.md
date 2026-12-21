# Hosted Agent Beacon metadata sender

Status: MESH-003 Release B is protected-deployed in production revision
`bfa70721d8f521b114c94e8d5a9c148d7de5d902`. An Organization administrator can create the
source-bound one-time enrollment. Operate it only on an isolated, customer-controlled adapter
host. Automated verification and activation are not hosted acceptance.

The `denali-agent-beacon-sender` command projects customer-managed Agent Beacon JSONL into
Denali's closed metadata-only profile. Beacon remains the collector. Denali does not install,
replace, fork, or duplicate Beacon's harness integrations.

## Hosted activation boundary

```text
customer-managed Beacon JSONL
  -> strict local metadata projection
  -> deterministic manifest.json + events.jsonl archive
  -> package-local owner-only spool and signed archive transport
  -> administrator-created, source-bound one-time enrollment
```

Release A deployed the profile, archive reader, worker, persistence constraints, health projection,
and package entrypoint before activation. Release B adds `agent_beacon` to the existing admin-only,
tenant-implicit enrollment route and browser. Do not reuse a token or state directory issued for
`openshell`, `runtime_sensor`, or `otlp_genai`; the sender and server both reject a different source
contract.

The active path uses the existing hosted topology:

```text
Beacon export on the operator-owned host
  -> Denali sender-side projection
  -> private bounded local spool
  -> signed same-origin /api/v1/runtime-evidence control requests
  -> checksum-bound private object PUT
  -> durable receipt, normalization, evaluation and cleanup chain
```

The sender never receives a Denali tenant UUID, Clerk Organization ID, server object key, Modal
proxy credential, database credential, provider credential, or customer cloud credential. When
Release B is active, the server resolves tenant, environment, sensor epoch, and source contract
from the one-time enrollment and Ed25519 identity.

## Supported input and provenance

Input is one regular, non-symlinked UTF-8 JSONL file no larger than 64 MiB. The sender permits at
most 100,000 nonblank records and 512 KiB per source line. It opens without following symlinks and
fails if the file identity, size, or modification time changes during the read.

Each line must be strict JSON with unique keys and finite numbers. The supported upstream boundary
is exact:

- project `Asymptote-Labs/agent-beacon`;
- `vendor=beacon`;
- `product=endpoint-agent`;
- `schema_version=1.0`;
- `event.kind=agent_runtime`; and
- a supported non-repeat action family from ADR 0048.

The archive manifest records the observed endpoint-agent and harness versions, accepted schema,
source/mapped/skipped counts, closed skip reasons, known unmapped field names, unknown-field count,
removed-content count, redacted-metadata count, capture interval, completeness, and closed loss
signals. The hosted worker recomputes retained-record claims from projected events and verifies the
signed total as retained plus the bounded skipped-record provenance sub-summary. Version strings
are provenance, not permission to accept an unreviewed schema or field.

## Metadata-only projection

The sender rebuilds rather than copies the source. The deterministic ZIP contains exactly
`manifest.json` and `events.jsonl` with fixed names, timestamps, modes, ordering, and canonical
JSON. Retry of the same source and profile produces the same archive digest.

The closed profile may retain bounded action, harness, model, tool, MCP, decision, timing, status,
destination, trace, token-count, file-operation, and CI-run metadata. It hashes selected stable
identifiers before retention. It excludes prompt and response text, messages, system context,
command lines and output, tool arguments and results, file paths and diff content, usernames,
hostnames, working directories, MCP resources, approval and policy explanations, raw records,
unknown field names and values, credentials, and arbitrary metadata.

Known-but-unmapped reviewed field names remain explicit. Unknown fields survive only as a count.
Content-bearing and invalid or credential-shaped mapped values survive only as counts. Unsupported
records are counted by closed reason and are not converted into activity. Known-unmapped or
unknown fields, unsupported records, invalid mapped metadata, source loss, incomplete capture, or
inferred fidelity make coverage partial. Expected content exclusion remains counted without
turning the metadata-only source into a content-coverage claim. If every source record is
unsupported, projection fails instead of reporting an empty complete capture.

## Operating sequence

An Organization administrator creates the one-time `agent_beacon` enrollment in Denali. On the
isolated adapter host, as its dedicated service account:

```bash
python -m pip install \
  'denali-ai-security[sensor] @ https://github.com/transilienceai/denali/archive/b7643ca3a4095823c9a1d9714a71dcf5657e3e1d.zip#sha256=21db08eea8b39428e41d4f4bc86756c34d37c307b92107cf2f6173e5429ef227'
install -d -m 0700 /var/lib/denali/agent-beacon-sender
denali-agent-beacon-sender \
  --state-dir /var/lib/denali/agent-beacon-sender \
  enroll --origin https://denali.transilience.cloud
```

The install command is intentionally bound to the immutable Release A source revision and its
download SHA-256. The `denali-ai-security` name is not published on the public Python Package
Index in this release; do not shorten the command to a name-only PyPI install or substitute an
unreviewed branch, tag, fork, archive, or digest. The gated clean-environment acceptance test in
`tests/test_agent_beacon_distribution.py` installs this exact artifact and verifies the executable,
distribution version, source revision, and archive hash.

The token is read from a non-echoing prompt and is never placed in argv or persisted. The sender
generates the Ed25519 private key locally and sends only the public key. Identity, key, checkpoint,
preparation area, and spool stay owner-only. Do not copy a state directory between hosts,
environments, or sensors.

Queue one atomically published Beacon JSONL export:

```bash
denali-agent-beacon-sender \
  --state-dir /var/lib/denali/agent-beacon-sender \
  enqueue /var/lib/beacon/exports/runtime-20261220T020000Z.jsonl
```

Use `--incomplete` and one or more `--loss-reason` values when the export is not complete. The
closed reasons are `buffer_overflow`, `local_storage_unavailable`, `policy_filtered`,
`sender_shutdown`, `source_unavailable`, and `telemetry_interrupted`.

The default spool holds at most 128 archives and 512 MiB. A valid projection that cannot enter a
full spool receives a sequence and durable `buffer_overflow` loss record. A missing or changed
queued archive becomes `local_storage_unavailable` for that exact sequence.

Send due evidence and loss receipts:

```bash
denali-agent-beacon-sender \
  --state-dir /var/lib/denali/agent-beacon-sender \
  flush --max-items 128
```

The shared spool sends the oldest sequence first, validates initiation, upload, and completion,
fsyncs the acknowledged checkpoint before deletion, retries transient failures with bounded
backoff and deterministic jitter, and retains permanent failures as blocked. An acknowledgement
means a durable receipt and job exist; it does not mean normalization, evaluation, or safety is
complete.

The [bounded development negative verifier](agent-beacon-negative-verifier.md) is a separate,
one-shot harness for a fixed signed transport, binding, replay, conflict, upload, and response
non-echo subset. It is not part of this sender, and cannot observe asynchronous worker rejection
or object cleanup. Its evidence therefore records
`worker_observed: false`, `cleanup_observed: false`, and `acceptance_claim: none`.

Record source intervals for which no JSONL export could be published:

```bash
denali-agent-beacon-sender \
  --state-dir /var/lib/denali/agent-beacon-sender \
  record-loss --count 4 --reason telemetry_interrupted
```

Inspect metadata-only local spool health with:

```bash
denali-agent-beacon-sender \
  --state-dir /var/lib/denali/agent-beacon-sender \
  status
```

Status includes sensor, environment, epoch, sequence checkpoint, queue and byte counts, pending
loss ranges, and blocked count. It never prints the private key, enrollment token, authorization
header, signature, nonce, archive contents, presigned URL, or a customer value. Exit status `75`
means a transient retry is pending. Exit status `2` means an item is blocked or local/protocol
state is invalid. Deleting the checkpoint or archive is not a supported way to clear either state.

## Activation, acceptance, and rollback

Release B activates the administrator-only enrollment writer and browser option in the same
reviewed change, then deploys the exact merged revision through the protected workflow. The source
is accepted only after the positive and negative hosted matrix in ADR 0048 passes against an
isolated Eiger source. A package entrypoint, successful local projection, durable unit test,
healthy badge, preview, activation deploy, one uploaded archive, or a passing development verifier
is not acceptance.

To roll back an activated source, first close and hide new enrollment, disable or revoke existing
Agent Beacon sensors, stop senders, let accepted jobs and object cleanup converge, and verify
retained health. Roll back only to the Agent-Beacon-aware compatibility revision. Do not roll back
to pre-migration code while Agent Beacon rows or retained evidence exist.
