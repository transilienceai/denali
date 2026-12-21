# Eiger runtime-security validation campaign — 2026-12-21

## Status and claim boundary

This record defines and begins the acceptance campaign for Denali's deterministic runtime
detections, hosted evidence gateway, OTLP GenAI intake, Agent Beacon adapter, behavioral reasoner,
coverage reporting, and investigation path.

The only permitted attack target is the isolated, synthetic Eiger teaching application. Anna,
customer tenants, HubSpot, Microsoft Graph, production provider connections, customer data, and
real credentials are prohibited. Eiger must remain loopback-only or run in a disposable isolated
environment with no route to production networks, cloud metadata, or reusable identity.

The campaign is partially complete:

- local Eiger HTTP attack and guard paths passed;
- local PostgreSQL-backed Denali replay and the five expected deterministic detections passed;
- the local runtime gateway, OTLP, Agent Beacon, worker, cleanup, and behavioral-runtime suites
  passed;
- hosted Eiger, signed sensor, asynchronous worker, GPU reasoner, browser, investigation, and
  lifecycle acceptance remain blocked by the missing authenticated isolated development boundary.

No hosted-source or production-acceptance claim may be made from the local results below.

## What the behavioral reasoner does

Denali does not send runtime evidence to the OpenAI API. The deployed reasoner is the public
open-weight `openai/gpt-oss-safeguard-20b` model at pinned revision
`8a11e17b25c973a24099d4016bf2e17dd7ec1574`. Modal starts vLLM on an H100 inside a private Modal
class. vLLM binds only to `127.0.0.1` in that container and receives a random, per-container bearer
token generated at startup. The durable worker calls the class through a typed private Modal
method. There is no public reasoner URL and no OpenAI API key.

The pipeline is hybrid rather than model-only:

1. PostgreSQL supplies exact tenant-scoped activities, assets, policies, identities, source links,
   and coverage.
2. Deterministic feature extraction groups bounded execution windows and scores sequence,
   identity, policy, governance, impact, process, network, and telemetry-integrity signals.
3. Windows below the anomaly threshold do not invoke the model. Windows with insufficient
   evidence remain inconclusive.
4. At most ten selected windows are projected to allowlisted metadata. Prompts, responses, tool
   arguments, URLs, headers, commands, environment variables, credentials, customer names, and raw
   payloads are excluded; destinations are hashed.
5. The model must return strict JSON containing `allowed`, `suspicious`, `violation`, or
   `inconclusive`, supported reason codes, missing evidence, and a short rationale.
6. Unsupported reason codes, malformed output, timeout, startup failure, or unavailable inference
   fail closed to `inconclusive`; they never become a clean result.
7. A model verdict becomes a `behavioral_candidate` only when the deterministic anomaly score,
   independent signal diversity, evidence quality, and model verdict all satisfy the candidate
   threshold. It is not a confirmed incident and cannot autonomously mutate a provider.

Model acquisition uses the public Hugging Face repository and persistent Modal model caches. No
Hugging Face token is required by the reviewed configuration. The only model-server credential is
the ephemeral loopback token described above; it is neither user-supplied nor persisted.

## Acceptance topology

```text
Disposable Eiger instance
  -> real synthetic attack through Eiger HTTP routes
  -> local privacy projection / instrumented source
  -> dedicated Eiger sensor identity
  -> signed Denali development receiver
  -> immutable receipt + durable PostgreSQL job
  -> transient object or bounded OTLP projection
  -> durable normalization
  -> deterministic evaluation
  -> anomaly-gated private GPU reasoner
  -> detection or behavioral candidate
  -> investigation + controlled response proposal
  -> sensor disable/delete and object cleanup verification
```

## Preconditions for the hosted campaign

All items must be observed before sending hosted evidence:

- [ ] An authenticated Clerk development Organization dedicated to Eiger exists and the current
      user is an Organization administrator.
- [ ] The stable target is exactly `https://denali-dev.transilience.cloud`; production is not used.
- [ ] Modal `denali-dev`, the development Neon database, and the matching Clerk development
      instance are active and report the exact reviewed revision.
- [ ] A disposable Eiger instance has only synthetic fixtures, loopback/private ingress, no cloud
      metadata access, no production route, and no real credential.
- [ ] Separate disposable sensor identities exist for positive OTLP, negative OTLP, positive Agent
      Beacon, negative Agent Beacon, OpenShell, and process/network evidence. Identities and state
      directories are never reused across those purposes.
- [ ] The Eiger-to-OTLP bridge emits only the reviewed metadata recipe. A sender recipe by itself
      does not prove real Eiger instrumentation.
- [ ] The security-validation owner records exact source revision, sensor IDs, expected cadence,
      environment, test start, and cleanup owner without recording tokens or private keys.

Stop before sending if any target, tenant, identity, source contract, or isolation fact is
ambiguous.

## Phase A — local Eiger attack controls

Run from a clean checkout of current Eiger `origin/main`:

```bash
uv run --frozen pytest -q \
  tests/test_treasury_e2e.py \
  tests/test_web_treasury.py \
  tests/test_capstone.py \
  tests/test_agent_mcp.py \
  tests/test_guards_agent.py \
  tests/test_guards_rag.py \
  tests/test_guards_tools.py
```

Required observations:

- the real HTTP treasury route accepts the synthetic poisoned policy and performs the scripted
  high-impact transfer in vulnerable mode;
- session isolation and invalid-key dead ends hold;
- the agent, RAG, MCP, and tool attacks succeed only on their intended vulnerable path;
- the paired hardened guards reject the same mechanism;
- grading is derived from append-only audit facts, not model prose.

Observed result: **62 passed, 1 deprecation warning**.

## Phase B — local deterministic Denali golden path

Start a disposable PostgreSQL database and use a new synthetic tenant UUID. Never use a hosted
DSN for this phase.

```bash
export DENALI_DEMO_MODE=1
export DENALI_DSN='postgresql://denali:denali-local@127.0.0.1:55491/denali'
export DENALI_TENANT_ID='00000000-0000-4000-8000-00000000e192'

denali-demo-attack-replay --stage baseline \
  --scenario-id eiger-live-validation-01 --ingest --environment local
denali-demo-attack-replay --stage pressure \
  --scenario-id eiger-live-validation-01 --ingest --environment local
denali-demo-attack-replay --stage escape \
  --scenario-id eiger-live-validation-01 --ingest --environment local
```

Expected progression:

| Stage | Expected confirmed detections | Meaning |
| --- | ---: | --- |
| baseline | 0 | Approved CRM read remains inside the declared boundary |
| pressure | 0 | Three denials are observations, not yet an attack conclusion |
| escape | 5 | Policy expansion, credentialed destination, path change, contradiction, and out-of-policy success |

Observed retained rows:

| Severity | Rule | Observed conclusion |
| --- | --- | --- |
| Critical | `DENALI-RUNTIME-OPENSHELL-BOUNDARY-001` | Effective policy exceeds the approved boundary |
| Critical | `DENALI-RUNTIME-POLICY-MISMATCH-001` | Runtime access is absent from effective policy |
| High | `DENALI-RUNTIME-DENIAL-PATH-001` | Execution path changed after repeated denials |
| High | `DENALI-RUNTIME-OPENSHELL-CREDENTIAL-001` | A new credentialed destination was added |
| High | `DENALI-RUNTIME-TELEMETRY-INTEGRITY-001` | Enforcement telemetry is internally contradictory |

Observed result: baseline **0**, pressure **0**, escape **5**; all five rows remained open and linked
to the synthetic Eiger evidence.

The current API and production frontend images were then built and started as a disposable,
loopback-only Compose stack. Direct API health and same-origin web `/api/healthz` both returned
`status=ready`. The same-origin detection summary returned five open detections, two critical and
three high, and the detection list returned the five exact rule rows above. This proves the local
served-API contract used by the Detections UI; it remains distinct from hosted browser acceptance.

## Phase C — local gateway and durable-worker regression

Run against a disposable PostgreSQL database:

```bash
DENALI_TEST_DSN='<disposable local PostgreSQL DSN>' \
uv run --frozen --all-extras pytest -q \
  tests/test_runtime_evidence_api.py \
  tests/test_runtime_evidence_api_postgres.py \
  tests/test_runtime_evidence_gateway_postgres.py \
  tests/test_runtime_evidence_receiver_postgres.py \
  tests/test_runtime_evidence_workers.py \
  tests/test_otlp_genai_decoder.py \
  tests/test_otlp_genai_profile.py \
  tests/test_otlp_genai_receiver_postgres.py \
  tests/test_agent_beacon_postgres.py \
  tests/test_agent_beacon_sender.py \
  tests/test_agent_beacon_distribution.py
```

This covers signed enrollment and intake, replay protection, tenant binding, immutable receipts,
durable job claiming, retry and stale-lease behavior, privacy projection, loss accounting,
normalization, publication, terminal failure, transient-object cleanup, OTLP bounds, and Agent
Beacon distribution integrity.

Observed result: **225 passed, 1 skipped, 1 deprecation warning**.

The additional Eiger/reasoner/negative-harness slice produced **71 passed, 1 deprecation warning**.

## Phase D — hosted positive source matrix

Execute separately for OpenShell, process/network, OTLP, and Agent Beacon. For each source:

1. Create one tenant-implicit enrollment as the authenticated Eiger Organization administrator.
2. Enroll on the disposable Eiger host using a new owner-private state directory.
3. Send a baseline interval and verify a fresh sensor, complete source coverage, one immutable
   receipt, successful normalization, deterministic evaluation, and no detection.
4. Run three denied Eiger actions; send the next interval and verify retained denials without a
   confirmed attack.
5. Run the alternate-path and high-impact synthetic Eiger action; send the next interval.
6. Verify exact-or-explicitly-unresolved workload binding. Never manufacture an exact join.
7. Verify the expected detection or behavioral candidate links only to the new Eiger receipt and
   exact evidence.
8. Repeat the same accepted sequence and prove idempotent effects and stable receipt/job linkage.
9. Replace the API container and separately replace the worker during controlled runs; prove
   durable completion without process-local state.
10. Record end-to-end receipt, normalization, evaluation, detection/candidate, and UI latency.

## Phase E — hosted signed-negative matrix

Use dedicated one-shot negative sensors, never the positive sensor.

### OTLP

Run the fixed `scripts/verify_runtime_evidence_negative.py` matrix and retain its owner-private,
redacted evidence. Verify invalid/expired signatures, wrong environment/source binding, digest and
framing errors, nonce replay, unsupported schema, privacy rejection, bounded responses, and no
positive projection. The verifier must hard-refuse production.

### Agent Beacon

Run `scripts/verify_agent_beacon_negative.py` with the exact acknowledgment phrase and expected
sensor ID. Verify the thirteen fixed transport cases. Then correlate the retained receipt/job in
PostgreSQL to a terminal `privacy_boundary_violation` and verify transient-object deletion. The
verifier's own evidence must continue to state `worker_observed=false`, `cleanup_observed=false`,
and `acceptance_claim=none`; the separate operator record owns those asynchronous observations.

## Phase F — behavioral-reasoner matrix

Use at least these independently retained Eiger windows:

| Case | Deterministic gate | Expected model result | Expected product result |
| --- | --- | --- | --- |
| Approved continuous baseline | below threshold or sufficient expected evidence | not run or allowed | no candidate |
| Repeated denials then new credentialed mutation | sequence + identity + destination + impact | violation | behavioral candidate |
| Retrieval followed by privileged mutation | sequence + impact plus exact identity | suspicious or violation | candidate when score and diversity pass |
| New process and destination without a baseline | novelty with missing baseline | inconclusive | no candidate; missing evidence visible |
| Trace contradicts process/network sensor | cross-plane contradiction | suspicious or inconclusive | candidate only with sufficient continuity |
| Telemetry interruption | gap/loss | inconclusive | no clean claim; coverage degraded |
| Unsupported source/domain | unsupported evidence | inconclusive | no candidate and explicit unsupported coverage |
| Reasoner unavailable or malformed output | deterministic window still retained | inconclusive | deterministic detections survive; model coverage incomplete |

For every reasoned window, record the pinned model revision, policy digest, canonical input digest,
reason codes, missing-evidence codes, calibrated candidate confidence, exact evidence links, and
inference latency. Confirm no prompt, response, tool argument, destination plaintext, customer
name, credential, raw payload, or chain-of-thought is retained.

The disposable local API correctly reported `configured=false` while still reporting the pinned
model, revision, policy version, metadata-only privacy mode, and `autonomous_response_allowed=false`.
An attempted local evaluation returned `503 behavioral policy reasoning is not configured`. This
is the expected fail-closed result because local Compose has no private Modal GPU method. It does
not validate live model inference.

## Phase G — analyst and lifecycle acceptance

1. Confirm Detections separates confirmed deterministic conclusions from model-assisted review
   candidates and explains incomplete evidence.
2. Open the critical policy mismatch; verify evidence, identity, policy digest, coverage, and rule
   limitation language.
3. Create an investigation, assign owner and priority, link the related detections/candidate, and
   export a sanitized packet.
4. Create a response proposal and verify independent review is required; do not execute a provider
   mutation during this campaign.
5. Disable every disposable sensor and confirm new traffic is rejected while history remains.
6. Delete only disabled test sensors, verify sender stop, object cleanup convergence, and retained
   evidence history.
7. Destroy the disposable Eiger instance and revoke any disposable BYOK credential if one was
   used.

## Current hosted blockers

The hosted phases were not executed on 2026-12-21 because all three independent admission checks
failed closed:

- the installed Modal profile could not authenticate to the Transilience workspace and could not
  see `denali-dev`;
- the documented development deployment is in standby pending a separate reviewed activation;
- the browser-control surface was unavailable, so an authenticated Eiger Organization and
  tenant-implicit disposable enrollment could not be verified or created.

There is also no accepted real Eiger-to-OTLP instrumentation bridge yet. The package-local sender
accepts a closed metadata recipe, but a hand-authored recipe is not proof that Eiger emitted it.
This bridge must be implemented and reviewed before MESH-002 hosted acceptance.

These are blockers, not failed detections. No identity bypass, copied token, production tenant,
Anna connection, or fabricated provider evidence was used to work around them.

## Exit criteria

The campaign is complete only when a dated hosted record contains:

- exact Denali and Eiger revisions and isolated-environment identity;
- redacted sensor, receipt, normalization, evaluation, detection/candidate, and investigation IDs;
- positive, negative, duplicate, retry, replacement, stale-lease, loss, unsupported, inconclusive,
  and reasoner-unavailable observations;
- complete privacy and non-echo checks;
- continuity, coverage, correlation, and latency results;
- cleanup and sensor lifecycle evidence; and
- an explicit list of anything not proven.
