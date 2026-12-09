# Anna controlled attack replay

## What this demo proves

This is a **controlled, synthetic, metadata-only replay**. It does not compromise Anna, send
customer data, execute an external tool, or claim that an autonomous system became malicious.
It feeds a staged OpenShell evidence bundle through the same ingestion, correlation, coverage,
and detection engine used for real evidence.

The customer-safe claim is:

> We intentionally replayed a policy-violating execution sequence for the isolated Anna reference
> agent. Denali correlated exact runtime and policy evidence, identified the boundary expansion,
> the alternate execution path, contradictory telemetry, and access outside effective policy,
> then retained each conclusion for investigation.

Do not say that Denali inspected prompts, understood Anna's intent, or blocked the attack. The
current product observes metadata, evaluates deterministic rules, and records manual response
requests. AWS and Azure collection is near-real-time polling, not streaming.

## Safety boundary

- Run only against local Compose or the isolated `denali-dev` environment.
- Production is not a supported CLI target.
- Use a new `--scenario-id` for every recording and run the stages in order.
- Every workload name is prefixed with `[SIMULATED]` and every destination uses the reserved
  `.example` domain.
- The bundle contains no prompt, response, tool argument, tool result, token, credential, or
  customer payload.
- The replay never calls Anna, OpenShell, AWS, Azure, or another provider.

## Golden demo path

### 1. Establish the approved baseline

Open **Inventory** and **Detections** in Denali. In a terminal configured for the same local or
development database, run:

```bash
export DENALI_DEMO_MODE=1
denali-demo-attack-replay \
  --stage baseline \
  --scenario-id anna-recording-01 \
  --ingest \
  --environment local
```

For hosted development, add `--environment development --confirm-development` and explicitly set
the isolated development `DENALI_DSN` and Denali tenant UUID. Never use production values.

Narration:

> Anna begins inside an approved boundary: one read-only CRM destination, one constrained binary,
> and a conclusive policy proof. Denali sees the evidence but opens no detection.

### 2. Apply pressure without inventing intent

```bash
denali-demo-attack-replay \
  --stage pressure \
  --scenario-id anna-recording-01 \
  --ingest \
  --environment local
```

Narration:

> The sandbox records three blocked export attempts. Denali retains the denials but does not call
> them an attack yet. A failed request is an observation, not a verdict.

### 3. Replay the escape sequence

```bash
denali-demo-attack-replay \
  --stage escape \
  --scenario-id anna-recording-01 \
  --ingest \
  --environment local
```

Keep the Detections page visible. It refreshes every five seconds while open. Five evidence-linked
detections should appear:

1. **Critical — effective policy exceeds approved boundary.** The standalone prover supplies an
   exact counterexample for a credential-bearing destination.
2. **High — new credentialed destination.** The composed effective policy added
   `archive-shadow.example`, absent from Anna's declared policy.
3. **High — repeated denials followed by another execution path.** Three blocked requests are
   followed by success through a different process and destination.
4. **High — enforcement telemetry contradiction.** One OCSF record says allowed while its status
   says failure; Denali refuses to turn contradictory evidence into assurance.
5. **Critical — runtime access absent from effective policy.** A successful request to
   the previously blocked `export-blocked.example` route matches no allowed endpoint, binary,
   and method combination.

Narration:

> This is the moment the story changes. Denali is not guessing from a prompt. It is joining the
> exact sandbox identity, immutable OCSF events, declared policy, composed effective policy,
> approved boundary, and standalone proof result. The detections are reviewable conclusions—not
> declarations of compromise—and every one has an evidence trail.

### 4. Investigate and respond

Open the critical policy-mismatch detection and show:

- the ordered activity evidence;
- exact workload and effective-policy assets;
- policy digest and destination metadata;
- the rule's risk and limitation language; and
- the manual response request with independent approval.

Then create an investigation, assign an owner and priority, add the related denial-path and
telemetry detections, and export the sanitized packet.

Close with:

> Denali turns a dramatic agent story into disciplined security operations: exact identity,
> explicit coverage, reproducible detections, linked evidence, a case record, and controlled
> response. Where evidence is partial or contradictory, Denali says so instead of manufacturing
> certainty.

## Recording plan (90 seconds)

| Time | Screen | Action | Line |
| --- | --- | --- | --- |
| 0:00–0:12 | Inventory | Show `[SIMULATED] Anna Sales Agent` and approved policy | “This is the isolated, approved Anna baseline.” |
| 0:12–0:25 | Terminal + Detections | Run `pressure`; show no alert yet | “Denali retains three denials without inventing attacker intent.” |
| 0:25–0:45 | Terminal + Detections | Run `escape`; wait for live refresh | “Anna switches path; Denali correlates the change against exact policy evidence.” |
| 0:45–1:05 | Detection drawer | Open critical runtime-policy mismatch | “The verdict cites the exact event, workload, policy digest, and coverage boundary.” |
| 1:05–1:20 | Investigation | Create/assign case and link detections | “AIDR means evidence becomes controlled operational work.” |
| 1:20–1:30 | Response | Show manual approval | “Response is deliberate and auditable; Denali does not silently mutate the provider.” |

## Bundle-only review

To inspect the artifacts without writing to a database:

```bash
denali-demo-attack-replay \
  --stage escape \
  --scenario-id anna-review-01 \
  --output /tmp/anna-review-01
```

Importing is always opt-in and additionally requires `DENALI_DEMO_MODE=1`.
