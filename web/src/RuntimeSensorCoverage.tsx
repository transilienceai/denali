import {
  Bot,
  CircleAlert,
  CircleCheck,
  CircleHelp,
  Clock3,
  Copy,
  Fingerprint,
  Gauge,
  Network,
  Plus,
  Power,
  RefreshCw,
  RadioTower,
  ShieldCheck,
  Trash2,
  Waypoints,
  X,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  api,
  type RuntimeEvidenceEnrollmentSourceContract,
  type RuntimeSensorEnrollment,
  type RuntimeSensorExpectedEnrollment,
  type RuntimeSensorHealth,
  type RuntimeSensorHealthItem,
} from "./api";
import type { Asset } from "./types";
import { LoadingStatus } from "./LoadingState";

type StateTone = "good" | "attention" | "critical" | "neutral" | "working";
type SensorFilter = "all" | "attention" | "complete" | "inactive";

const REPORTING_TONES: Record<RuntimeSensorHealthItem["reporting_state"], StateTone> = {
  fresh: "good",
  stale: "attention",
  silent: "attention",
  disabled: "neutral",
  deleted: "neutral",
};

const SOURCE_HEALTH_TONES: Record<RuntimeSensorHealthItem["source_health_state"], StateTone> = {
  healthy: "good",
  degraded: "attention",
  unsupported: "critical",
  stale: "attention",
  silent: "attention",
  disabled: "neutral",
  deleted: "neutral",
};

const COVERAGE_TONES: Record<RuntimeSensorHealthItem["coverage_state"], StateTone> = {
  complete: "good",
  partial: "attention",
  unknown: "neutral",
  not_supported: "critical",
  failed: "critical",
};

const PIPELINE_TONES: Record<RuntimeSensorHealthItem["pipeline"]["state"], StateTone> = {
  no_evidence: "neutral",
  normalization_missing: "attention",
  normalization_queued: "working",
  normalizing: "working",
  normalization_failed: "critical",
  normalization_unsupported: "critical",
  normalization_coverage_unknown: "neutral",
  otlp_projection_missing: "attention",
  evaluation_missing: "attention",
  evaluation_queued: "working",
  evaluating: "working",
  evaluation_failed: "critical",
  behavior_queued: "working",
  reasoning: "working",
  behavior_failed: "critical",
  partial: "attention",
  complete: "good",
};

const REASON_LABELS: Record<string, string> = {
  never_reported: "Never reported",
  reporting_stale: "Reporting stale",
  unresolved_sequence_gap: "Unresolved sequence gap",
  loss_reported: "Loss reported",
  sequence_contradiction: "Sequence contradiction",
  source_clock_skew: "Source clock skew",
  unsupported_schema: "Unsupported schema",
  no_evidence: "No accepted evidence",
  normalization_missing: "Normalization missing",
  normalization_queued: "Normalization queued",
  normalizing: "Normalizing",
  normalization_failed: "Normalization failed",
  normalization_unsupported: "Normalization unsupported",
  normalization_coverage_unknown: "Normalization coverage unknown",
  otlp_projection_missing: "OTLP projection missing",
  evaluation_missing: "Evaluation missing",
  evaluation_queued: "Evaluation queued",
  evaluating: "Evaluating",
  evaluation_failed: "Evaluation failed",
  behavior_queued: "Behavior analysis queued",
  reasoning: "Behavior analysis running",
  behavior_failed: "Behavior analysis failed",
  reasoner_unsupported: "Behavior reasoner unsupported",
  reasoner_unavailable: "Behavior reasoner unavailable",
  reasoner_inconclusive: "Behavior reasoner inconclusive",
  reasoner_abstained: "Behavior reasoner abstained",
  reasoner_failed: "Behavior reasoner failed",
  sensor_disabled: "Sensor disabled",
  sensor_deleted: "Sensor deleted",
};

function titleCase(value: string) {
  return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function formatTimestamp(value: string | null) {
  if (!value) return "Not observed";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.valueOf())) return "Unknown time";
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
  }).format(parsed);
}

function formatDuration(value: number | null) {
  if (value === null) return "Not available";
  if (value < 60) return `${value}s`;
  if (value < 3600) return `${Math.floor(value / 60)}m ${value % 60}s`;
  const hours = Math.floor(value / 3600);
  const minutes = Math.floor((value % 3600) / 60);
  return `${hours}h ${minutes}m`;
}

function formatCadence(value: number) {
  if (value < 60) return `Every ${value} seconds`;
  if (value % 3600 === 0) return `Every ${value / 3600} ${value === 3600 ? "hour" : "hours"}`;
  if (value % 60 === 0) return `Every ${value / 60} minutes`;
  return `Every ${formatDuration(value)}`;
}

function StateIcon({ tone }: { tone: StateTone }) {
  const Icon = tone === "good" ? CircleCheck : tone === "critical" || tone === "attention" ? CircleAlert : CircleHelp;
  return <Icon aria-hidden="true" />;
}

function StateBadge({ label, value, tone }: { label: string; value: string; tone: StateTone }) {
  return <div className="runtime-sensor-state">
    <span>{label}</span>
    <strong className={`runtime-state-badge ${tone}`}><StateIcon tone={tone} />{value}</strong>
  </div>;
}

function Metric({ label, value, detail, tone = "neutral", Icon }: {
  label: string;
  value: number;
  detail: string;
  tone?: StateTone;
  Icon: LucideIcon;
}) {
  return <div className={`runtime-health-metric ${tone}`}>
    <span><Icon aria-hidden="true" /></span>
    <div><small>{label}</small><strong>{value}</strong><p>{detail}</p></div>
  </div>;
}

export function runtimeSensorNeedsAttention(item: RuntimeSensorHealthItem) {
  return item.source_health_state !== "healthy"
    || item.pipeline.state !== "complete"
    || item.coverage_state !== "complete"
    || item.continuity.state !== "complete";
}

function filterSensor(item: RuntimeSensorHealthItem, filter: SensorFilter, query: string) {
  const matchesQuery = !query || [
    item.display_name,
    item.environment,
    item.source_contract,
    item.workload_asset_id ?? "",
    item.id,
  ].some((value) => value.toLocaleLowerCase().includes(query));
  if (!matchesQuery) return false;
  if (filter === "attention") return runtimeSensorNeedsAttention(item);
  if (filter === "complete") return item.coverage_state === "complete";
  if (filter === "inactive") return item.lifecycle_state !== "active";
  return true;
}

function CoverageReasons({ reasons }: { reasons: string[] }) {
  if (reasons.length === 0) return <p className="runtime-coverage-reasons complete"><CircleCheck aria-hidden="true" />No current coverage gaps are reported.</p>;
  return <div className="runtime-coverage-reasons" aria-label="Coverage limitations">
    <strong>Why coverage is not complete</strong>
    <div>{reasons.map((reason) => <span key={reason}>{REASON_LABELS[reason] ?? titleCase(reason)}</span>)}</div>
  </div>;
}

function IntegrityMetric({ label, value, detail, tone }: {
  label: string;
  value: number | string;
  detail: string;
  tone: StateTone;
}) {
  return <div className={`runtime-integrity-metric ${tone}`}>
    <small>{label}</small><strong>{value}</strong><span>{detail}</span>
  </div>;
}

function SensorCard({ item, canWrite = false, busyAction = null, onDisable, onDelete }: {
  item: RuntimeSensorHealthItem;
  canWrite?: boolean;
  busyAction?: string | null;
  onDisable?: (sensor: RuntimeSensorHealthItem) => void;
  onDelete?: (sensor: RuntimeSensorHealthItem) => void;
}) {
  const ContractIcon = item.source_contract === "openshell"
    ? ShieldCheck
    : item.source_contract === "otlp_genai"
      ? RadioTower
      : item.source_contract === "agent_beacon"
        ? Bot
      : Network;
  const attention = runtimeSensorNeedsAttention(item);
  const otlp = item.otlp;
  const isAgentBeacon = item.source_contract === "agent_beacon";
  const disableAction = `disable:${item.id}`;
  const deleteAction = `delete:${item.id}`;
  const headingId = `runtime-sensor-${item.id}`;
  return <article className="runtime-sensor-card" data-attention={attention} aria-labelledby={headingId}>
    <header>
      <span className="runtime-sensor-icon"><ContractIcon aria-hidden="true" /></span>
      <div>
        <small>{item.source_contract === "openshell" ? "OpenShell evidence" : item.source_contract === "otlp_genai" ? "OTLP GenAI metadata" : item.source_contract === "agent_beacon" ? "Agent Beacon harness metadata" : "Runtime sensor evidence"}</small>
        <h4 id={headingId}>{item.display_name}</h4>
        <p>{item.environment} · epoch {item.epoch} · {formatCadence(item.expected_cadence_seconds)}</p>
      </div>
      <div className="runtime-sensor-card-lifecycle">
        <span className={`runtime-lifecycle ${item.lifecycle_state}`}>{titleCase(item.lifecycle_state)}</span>
        {canWrite && item.lifecycle_state === "active" && onDisable && <button type="button" className="secondary-action" disabled={busyAction !== null} onClick={() => onDisable(item)}>{busyAction === disableAction ? <RefreshCw className="spin" aria-hidden="true" /> : <Power aria-hidden="true" />}{busyAction === disableAction ? "Disabling…" : "Disable"}</button>}
        {canWrite && item.lifecycle_state === "disabled" && onDelete && <button type="button" className="danger-action" disabled={busyAction !== null} onClick={() => onDelete(item)}>{busyAction === deleteAction ? <RefreshCw className="spin" aria-hidden="true" /> : <Trash2 aria-hidden="true" />}{busyAction === deleteAction ? "Deleting…" : "Delete"}</button>}
      </div>
    </header>

    <div className="runtime-sensor-states" aria-label="Independent runtime evidence states">
      <StateBadge label="Reporting" value={titleCase(item.reporting_state)} tone={REPORTING_TONES[item.reporting_state]} />
      <StateBadge label="Source health" value={titleCase(item.source_health_state)} tone={SOURCE_HEALTH_TONES[item.source_health_state]} />
      <StateBadge label="Processing" value={titleCase(item.pipeline.state)} tone={PIPELINE_TONES[item.pipeline.state]} />
      <StateBadge label="Coverage" value={titleCase(item.coverage_state)} tone={COVERAGE_TONES[item.coverage_state]} />
    </div>

    <div className="runtime-sensor-recency">
      <span><Clock3 aria-hidden="true" /><small>Last accepted</small><strong>{formatTimestamp(item.last_accepted_at)}</strong></span>
      <span><Waypoints aria-hidden="true" /><small>Last normalized</small><strong>{formatTimestamp(item.last_normalized_at)}</strong></span>
      <span><Fingerprint aria-hidden="true" /><small>Workload binding</small><strong>{item.workload_asset_id ?? "Unresolved"}</strong></span>
    </div>

    <CoverageReasons reasons={item.coverage_reasons} />

    <details className="runtime-sensor-evidence" open={attention}>
      <summary>Operational evidence and continuity</summary>
      <div className="runtime-integrity-grid">
        <IntegrityMetric
          label="Sequence continuity"
          value={item.continuity.state === "complete" ? "Complete" : "Incomplete"}
          detail={`${item.continuity.unresolved_gap_count} gaps · ${item.continuity.unresolved_sequence_count} sequences unresolved`}
          tone={item.continuity.state === "complete" ? "good" : "attention"}
        />
        <IntegrityMetric label="Accepted batches" value={item.continuity.accepted_count} detail={`High watermark ${item.continuity.highest_accepted_sequence}`} tone="neutral" />
        <IntegrityMetric label="Explicit loss" value={item.continuity.loss_count} detail={`Last: ${formatTimestamp(item.continuity.last_loss_at)}`} tone={item.continuity.loss_count > 0 ? "attention" : "good"} />
        <IntegrityMetric label="Contradictions" value={item.continuity.contradiction_count} detail={`Last: ${formatTimestamp(item.continuity.last_contradiction_at)}`} tone={item.continuity.contradiction_count > 0 ? "critical" : "good"} />
        <IntegrityMetric label="Exact duplicates" value={item.continuity.duplicate_count} detail="Retained; not a coverage failure by itself" tone="neutral" />
        <IntegrityMetric label="Clock skew" value={item.continuity.clock_skew_count} detail={`Last: ${formatTimestamp(item.continuity.last_clock_skew_at)}`} tone={item.continuity.clock_skew_count > 0 ? "attention" : "good"} />
      </div>
      <div className="runtime-pipeline-properties">
        <div><small>Schema</small><strong className={item.schema.state === "supported" ? "good" : "critical"}>{titleCase(item.schema.state)}</strong><span>{item.schema.resolved_version ? `Resolved ${item.schema.resolved_version}` : "No resolved version"}{item.schema.rejection_count > 0 ? ` · ${item.schema.rejection_count} rejected` : ""}</span></div>
        <div><small>Rejected ingress</small><strong className={item.authentication.state === "healthy" ? "good" : "neutral"}>{titleCase(item.authentication.state)}</strong><span>{item.authentication.failure_count} sampled rejected requests{item.authentication.tamper_suspected ? " · signed content mismatch observed" : ""}; informational only</span></div>
        <div><small>Normalization lag</small><strong>{formatDuration(item.pipeline.normalization_lag_seconds)}</strong><span>{item.pipeline.normalization_state ? titleCase(item.pipeline.normalization_state) : "No job state"}</span></div>
        <div><small>Evaluation lag</small><strong>{formatDuration(item.pipeline.evaluation_lag_seconds)}</strong><span>{item.pipeline.evaluation_coverage_state ? `${titleCase(item.pipeline.evaluation_coverage_state)} evaluation coverage` : "No coverage conclusion"}</span></div>
        <div><small>Behavior analysis</small><strong>{titleCase(item.pipeline.behavior_state)}</strong><span>Optional reasoning; separate from deterministic source health</span></div>
        {otlp?.applicable && <div><small>OTLP projection</small><strong className={otlp.projection_present ? "good" : "critical"}>{otlp.projection_present ? `${otlp.record_count ?? 0} ${otlp.signal ?? "records"}` : "Missing"}</strong><span>{otlp.redacted_attribute_count ?? 0} content attributes redacted · {otlp.unmapped_attribute_count ?? 0} unmapped</span></div>}
        {isAgentBeacon && <div><small>Agent Beacon compatibility</small><strong>Existing sources only</strong><span>Health for previously configured sources remains visible. New enrollment and installation are not available.</span></div>}
        {isAgentBeacon && <div><small>Retained data boundary</small><strong>Reviewed metadata only</strong><span>Denali may retain harness, action, model, tool, decision, timing, status and destination metadata. Prompts, responses, command lines, tool arguments/results, file paths, local identities and arbitrary fields are excluded before transport.</span></div>}
      </div>
      <div className="runtime-trace-identifiers">
        <span>Sensor <code>{item.id}</code></span>
        <span>Receipt <code>{item.pipeline.latest_receipt_id ?? "Not available"}</code></span>
        <span>Normalization job <code>{item.pipeline.normalization_job_id ?? "Not available"}</code></span>
        <span>Evaluation job <code>{item.pipeline.evaluation_job_id ?? "Not available"}</code></span>
      </div>
    </details>
  </article>;
}

function PendingEnrollment({ enrollment, canWrite = false, busyAction = null, onRevoke }: {
  enrollment: RuntimeSensorExpectedEnrollment;
  canWrite?: boolean;
  busyAction?: string | null;
  onRevoke?: (enrollment: RuntimeSensorExpectedEnrollment) => void;
}) {
  const Icon = enrollment.source_contract === "openshell"
    ? ShieldCheck
    : enrollment.source_contract === "otlp_genai"
      ? RadioTower
      : enrollment.source_contract === "agent_beacon"
        ? Bot
      : Network;
  const revokeAction = `revoke:${enrollment.id}`;
  return <div className="runtime-pending-enrollment">
    <span><Icon aria-hidden="true" /></span>
    <div><strong>{enrollment.display_name}</strong><small>{titleCase(enrollment.source_contract)} · {enrollment.environment} · {formatCadence(enrollment.expected_cadence_seconds)}</small></div>
    <div><span className={`runtime-state-badge ${enrollment.state === "expired" ? "critical" : "attention"}`}><CircleAlert aria-hidden="true" />{titleCase(enrollment.state)}</span><small>Enrollment expires {formatTimestamp(enrollment.expires_at)}</small></div>
    {canWrite && onRevoke && <button type="button" className="secondary-action runtime-enrollment-revoke" disabled={busyAction !== null} onClick={() => onRevoke(enrollment)}>{busyAction === revokeAction ? <RefreshCw className="spin" aria-hidden="true" /> : <X aria-hidden="true" />}{busyAction === revokeAction ? "Revoking…" : "Revoke"}</button>}
  </div>;
}

export function RuntimeSensorCoverageView({ health, refreshing = false, refreshError = null, onRetry, onViewDetections, canWrite = false, onStartEnrollment, onRevokeEnrollment, onDisableSensor, onDeleteSensor, busyAction = null, actionError = null, administration = null }: {
  health: RuntimeSensorHealth;
  refreshing?: boolean;
  refreshError?: string | null;
  onRetry?: () => void;
  onViewDetections?: () => void;
  canWrite?: boolean;
  onStartEnrollment?: () => void;
  onRevokeEnrollment?: (enrollment: RuntimeSensorExpectedEnrollment) => void;
  onDisableSensor?: (sensor: RuntimeSensorHealthItem) => void;
  onDeleteSensor?: (sensor: RuntimeSensorHealthItem) => void;
  busyAction?: string | null;
  actionError?: string | null;
  administration?: ReactNode;
}) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<SensorFilter>("all");
  const normalizedQuery = query.trim().toLocaleLowerCase();
  const visibleSensors = useMemo(
    () => health.items.filter((item) => filterSensor(item, filter, normalizedQuery)),
    [filter, health.items, normalizedQuery],
  );
  const hasExpectedSources = health.summary.expected > 0 || health.summary.enrolled > 0;

  return <section className="runtime-sensor-coverage" aria-labelledby="runtime-sensor-coverage-heading" aria-busy={refreshing}>
    <header className="runtime-coverage-heading">
      <div><small>HOSTED RUNTIME EVIDENCE</small><h3 id="runtime-sensor-coverage-heading">Runtime evidence coverage</h3><p>Verify that expected senders are reporting continuously and that accepted evidence completes processing.</p></div>
      <div><span>{refreshing ? "Refreshing snapshot…" : `Snapshot ${formatTimestamp(health.as_of)}`}</span>{canWrite && onStartEnrollment && <button type="button" className="primary-action" disabled={busyAction !== null} onClick={onStartEnrollment}><Plus aria-hidden="true" />Enroll sender</button>}{onRetry && <button type="button" className="secondary-action" disabled={refreshing || busyAction !== null} onClick={onRetry}><RefreshCw className={refreshing ? "spin" : undefined} aria-hidden="true" />Refresh evidence</button>}</div>
    </header>

    {!canWrite && <div className="runtime-admin-boundary"><CircleHelp aria-hidden="true" /><span><strong>Read-only runtime evidence</strong>Organization members can inspect source health and coverage. An Organization administrator must enroll, disable, or delete senders.</span></div>}

    {administration}

    {actionError && <div className="runtime-action-error" role="alert"><CircleAlert aria-hidden="true" /><span><strong>Runtime sender operation failed</strong>{actionError}</span></div>}

    <div className="runtime-interpretation-boundary">
      <ShieldCheck aria-hidden="true" />
      <div><strong>Reporting is not a safety verdict</strong><p>Fresh telemetry means evidence arrived on schedule. It does not prove that an agent is safe, that a rule was applicable, or that no detection exists.</p></div>
      {onViewDetections && <button type="button" className="secondary-action" onClick={onViewDetections}>Review rule coverage</button>}
    </div>

    {refreshError && <div className="runtime-refresh-error" role="status"><CircleAlert aria-hidden="true" /><span><strong>Latest refresh failed</strong>{refreshError}. The prior timestamped snapshot remains visible.</span></div>}

    <div className="runtime-health-metrics">
      <Metric Icon={Waypoints} label="Expected sources" value={health.summary.expected} detail={`${health.summary.pending_enrollment} not yet enrolled`} tone={health.summary.pending_enrollment > 0 ? "attention" : "neutral"} />
      <Metric Icon={Fingerprint} label="Enrolled sensors" value={health.summary.enrolled} detail={`${health.summary.disabled} disabled · ${health.summary.deleted} deleted`} />
      <Metric Icon={Network} label="Reporting now" value={health.summary.reporting} detail={`${health.summary.stale} stale · ${health.summary.silent} silent`} tone={health.summary.stale + health.summary.silent > 0 ? "attention" : health.summary.reporting > 0 ? "good" : "neutral"} />
      <Metric Icon={CircleAlert} label="Source degradation" value={health.summary.source_degraded} detail="Continuity, integrity or schema limitations" tone={health.summary.source_degraded > 0 ? "critical" : "good"} />
      <Metric Icon={Gauge} label="Pipeline incomplete" value={health.summary.pipeline_incomplete} detail="Accepted evidence not fully evaluated" tone={health.summary.pipeline_incomplete > 0 ? "attention" : "good"} />
    </div>

    <div className="runtime-coverage-breakdown" aria-label="Processing coverage conclusions">
      <strong>Coverage conclusions</strong>
      {(Object.entries(health.summary.coverage) as Array<[keyof RuntimeSensorHealth["summary"]["coverage"], number]>).map(([state, count]) => <span className={COVERAGE_TONES[state]} key={state}><b>{count}</b>{titleCase(state)}</span>)}
    </div>

    {health.summary.truncated && <div className="runtime-truncation-warning" role="status"><CircleAlert aria-hidden="true" /><span><strong>Partial inventory shown</strong>The response reached its tenant-safe display bound. Counts and visible rows must not be interpreted as complete estate coverage.</span></div>}

    {health.pending_enrollments.length > 0 && <section className="runtime-pending-section" aria-labelledby="runtime-pending-heading">
      <header><div><h4 id="runtime-pending-heading">Expected but not enrolled</h4><p>These planned sources cannot establish runtime coverage until enrollment completes and signed evidence is accepted.</p></div><span>{health.pending_enrollments.length}</span></header>
      <div>{health.pending_enrollments.map((enrollment) => <PendingEnrollment enrollment={enrollment} canWrite={canWrite} busyAction={busyAction} onRevoke={onRevokeEnrollment} key={enrollment.id} />)}</div>
    </section>}

    {health.items.length > 0 && <>
      <div className="runtime-sensor-filterbar filterbar">
        <label className="search-field"><Network aria-hidden="true" /><span className="sr-only">Search runtime sensors</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search sensor, environment, workload, or ID…" /></label>
        <label className="select-field"><span className="sr-only">Filter runtime sensors</span><select value={filter} onChange={(event) => setFilter(event.target.value as SensorFilter)}><option value="all">All sensors</option><option value="attention">Needs attention</option><option value="complete">Complete coverage</option><option value="inactive">Disabled or deleted</option></select></label>
        <span className="runtime-sensor-result-count">{visibleSensors.length} of {health.items.length} sensors</span>
      </div>
      <div className="runtime-sensor-list">
        {visibleSensors.map((item) => <SensorCard item={item} canWrite={canWrite} busyAction={busyAction} onDisable={onDisableSensor} onDelete={onDeleteSensor} key={item.id} />)}
        {visibleSensors.length === 0 && <div className="runtime-sensor-empty"><CircleHelp aria-hidden="true" /><strong>No sensors match these filters</strong><span>Clear the search or choose a different health state.</span></div>}
      </div>
    </>}

    {!hasExpectedSources && <div className="runtime-sensor-empty unknown"><CircleHelp aria-hidden="true" /><strong>No runtime evidence coverage is established</strong><span>No source is currently expected or enrolled. This is unknown coverage—not evidence that production is safe.</span></div>}
  </section>;
}

type EnrollmentDraft = {
  display_name: string;
  source_contract: Exclude<RuntimeEvidenceEnrollmentSourceContract, "agent_beacon">;
  expected_cadence_seconds: number;
  workload_asset_id: string;
};

function EnrollmentAdministration({ assets, created, busy, onCreate, onClose }: {
  assets: Asset[];
  created: RuntimeSensorEnrollment | null;
  busy: boolean;
  onCreate: (draft: EnrollmentDraft) => Promise<void>;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState<EnrollmentDraft>({
    display_name: "",
    source_contract: "runtime_sensor",
    expected_cadence_seconds: 60,
    workload_asset_id: "",
  });
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const enrollmentTokenId = created ? `runtime-enrollment-token-${created.id}` : undefined;
  const installCommandId = created ? `runtime-enrollment-install-${created.id}` : undefined;
  const stateCommandId = created ? `runtime-enrollment-state-${created.id}` : undefined;
  const senderCommandId = created ? `runtime-enrollment-command-${created.id}` : undefined;
  const workloads = useMemo(
    () => assets.filter((asset) => asset.kind === "ai_workload" && asset.lifecycle_state !== "deleted")
      .sort((left, right) => (left.display_name ?? left.natural_key).localeCompare(right.display_name ?? right.natural_key)),
    [assets],
  );
  const senderCommand = created?.source_contract === "openshell"
    ? `denali-openshell-sender --state-dir /var/lib/denali/openshell-sender enroll --origin ${window.location.origin}`
    : created?.source_contract === "otlp_genai"
      ? `denali-otlp-genai-sender --state-dir /var/lib/denali/otlp-genai-sender enroll --origin ${window.location.origin}`
      : `denali-runtime-sensor-sender --state-dir /var/lib/denali/runtime-sensor-sender enroll --origin ${window.location.origin}`;
  const privacyBoundary = draft.source_contract === "otlp_genai"
    ? "The package-local sender accepts only a closed metadata recipe and validates generated trace or log Protobuf against Denali's reviewed profile. Denali projects it again in memory. Raw OTLP, prompts, responses, span names, log bodies, tool arguments/results, credentials, and unknown attributes are not retained."
    : "The sender contract excludes prompts, responses, tool arguments/results, credentials, headers, bodies, command arguments, and environment values.";

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await onCreate(draft);
  }

  async function copyToken() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.enrollment_token);
      setCopied(true);
      setCopyError(false);
    } catch {
      setCopied(false);
      setCopyError(true);
    }
  }

  return <section className="runtime-enrollment-admin" aria-labelledby="runtime-enrollment-admin-heading">
    <header><div><small>ADMINISTRATOR CONTROL</small><h4 id="runtime-enrollment-admin-heading">{created ? "Enroll the sender now" : "Create a one-time sender enrollment"}</h4><p>{created ? "This token cannot be recovered after this panel closes. The sender generates and retains its own private key." : "The active Organization and hosted environment are resolved by the server. No tenant identifier or credential is entered here."}</p></div><button type="button" className="secondary-action" disabled={busy} onClick={onClose}><X aria-hidden="true" />Close</button></header>
    {created ? <div className="runtime-enrollment-result" role="status">
      <div className="runtime-enrollment-warning"><CircleAlert aria-hidden="true" /><span><strong>Copy the token once</strong>Keep it only long enough to complete enrollment. Do not place it in a command line, ticket, log, screenshot, or repository.</span></div>
      <label htmlFor={enrollmentTokenId}><span>One-time enrollment token</span><div><code data-sensitive="true"><output id={enrollmentTokenId}>{created.enrollment_token}</output></code><button type="button" className="secondary-action" onClick={() => void copyToken()}><Copy aria-hidden="true" />{copied ? "Copied" : "Copy token"}</button></div>{copyError ? <small role="alert">Clipboard access failed. Select and copy the token manually; do not save it after enrollment.</small> : null}</label>
      {created.source_contract === "otlp_genai" ? <div className="runtime-enrollment-setup"><label htmlFor={installCommandId}><span>Install the package-local sender</span><code><output id={installCommandId}>python -m pip install 'denali-ai-security[otlp-sender]'</output></code></label><label htmlFor={stateCommandId}><span>Prepare owner-only state</span><code><output id={stateCommandId}>install -d -m 0700 /var/lib/denali/otlp-genai-sender</output></code><small>Run installation, directory preparation, enrollment, enqueue and flush as the dedicated sender service account.</small></label></div> : null}
      <label htmlFor={senderCommandId}><span>Run the package-local sender on the isolated host</span><code><output id={senderCommandId}>{senderCommand}</output></code><small>The sender creates and retains its Ed25519 private key in this state directory. Denali receives only the public key.</small></label>
      <div className="runtime-enrollment-facts"><span>Contract <strong>{titleCase(created.source_contract)}</strong></span><span>Expires <strong>{formatTimestamp(created.expires_at)}</strong></span><span>Workload binding <strong>{created.workload_asset_id ?? "Unresolved"}</strong></span></div>
    </div> : <form className="runtime-enrollment-form" aria-busy={busy} onSubmit={(event) => void submit(event)}>
      <label><span>Sender name</span><input required disabled={busy} autoComplete="off" maxLength={120} value={draft.display_name} onChange={(event) => setDraft((current) => ({ ...current, display_name: event.target.value }))} placeholder="Eiger runtime sensor" /></label>
      <label><span>Evidence contract</span><select disabled={busy} value={draft.source_contract} onChange={(event) => setDraft((current) => ({ ...current, source_contract: event.target.value as EnrollmentDraft["source_contract"] }))}><option value="runtime_sensor">Runtime sensor · process and network metadata</option><option value="openshell">OpenShell · policy, prover and OCSF metadata</option><option value="otlp_genai">OTLP GenAI · OpenTelemetry and OpenInference metadata</option></select></label>
      <label><span>Expected reporting cadence</span><select disabled={busy} value={draft.expected_cadence_seconds} onChange={(event) => setDraft((current) => ({ ...current, expected_cadence_seconds: Number(event.target.value) }))}><option value={30}>Every 30 seconds</option><option value={60}>Every minute</option><option value={300}>Every 5 minutes</option><option value={900}>Every 15 minutes</option><option value={3600}>Every hour</option></select></label>
      <label><span>Exact workload binding (optional)</span><select disabled={busy} value={draft.workload_asset_id} onChange={(event) => setDraft((current) => ({ ...current, workload_asset_id: event.target.value }))}><option value="">Unresolved until evidence links an exact workload</option>{workloads.map((asset) => <option value={asset.id} key={asset.id}>{asset.display_name ?? asset.natural_key} · {asset.natural_key}</option>)}</select><small>Only exact existing AI workloads are offered. Leaving this unresolved does not manufacture an identity edge.</small></label>
      <div className="runtime-enrollment-privacy"><ShieldCheck aria-hidden="true" /><span><strong>Metadata-only boundary</strong>{privacyBoundary}</span></div>
      <footer><button type="button" className="secondary-action" disabled={busy} onClick={onClose}>Cancel</button><button type="submit" className="primary-action" disabled={busy || !draft.display_name.trim()}>{busy ? <RefreshCw className="spin" aria-hidden="true" /> : <Plus aria-hidden="true" />}{busy ? "Creating…" : "Create one-time enrollment"}</button></footer>
    </form>}
  </section>;
}

export function RuntimeSensorCoverage({ refreshVersion, onViewDetections, canWrite = false, assets = [] }: { refreshVersion: number; onViewDetections: () => void; canWrite?: boolean; assets?: Asset[] }) {
  const [health, setHealth] = useState<RuntimeSensorHealth | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [retryVersion, setRetryVersion] = useState(0);
  const [showEnrollment, setShowEnrollment] = useState(false);
  const [createdEnrollment, setCreatedEnrollment] = useState<RuntimeSensorEnrollment | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const actionInFlight = useRef(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    api.runtimeEvidenceHealth()
      .then((result) => { if (!cancelled) setHealth(result); })
      .catch((cause) => { if (!cancelled) setError(cause instanceof Error ? cause.message : "Unable to load runtime evidence health"); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [refreshVersion, retryVersion]);

  function closeEnrollment() {
    setShowEnrollment(false);
    setCreatedEnrollment(null);
    setActionError(null);
  }

  async function createEnrollment(draft: EnrollmentDraft) {
    if (actionInFlight.current) return;
    actionInFlight.current = true;
    setBusyAction("create");
    setActionError(null);
    try {
      const created = await api.createRuntimeSensorEnrollment({
        display_name: draft.display_name.trim(),
        source_contract: draft.source_contract,
        expected_cadence_seconds: draft.expected_cadence_seconds,
        workload_asset_id: draft.workload_asset_id || null,
      });
      if (created.source_contract === "agent_beacon") {
        throw new Error("Agent Beacon enrollment and installation are not available yet.");
      }
      setCreatedEnrollment(created);
      setRetryVersion((value) => value + 1);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to create runtime sender enrollment");
    } finally {
      actionInFlight.current = false;
      setBusyAction(null);
    }
  }

  async function performAction(action: string, operation: () => Promise<unknown>) {
    if (actionInFlight.current) return;
    actionInFlight.current = true;
    setBusyAction(action);
    setActionError(null);
    try {
      await operation();
      setRetryVersion((value) => value + 1);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to update runtime sender");
    } finally {
      actionInFlight.current = false;
      setBusyAction(null);
    }
  }

  function revokeEnrollment(enrollment: RuntimeSensorExpectedEnrollment) {
    if (!window.confirm(`Revoke the one-time enrollment for “${enrollment.display_name}”? A sender that has not enrolled will no longer be able to use it.`)) return;
    void performAction(`revoke:${enrollment.id}`, () => api.revokeRuntimeSensorEnrollment(enrollment.id));
  }

  function disableSensor(sensor: RuntimeSensorHealthItem) {
    if (!window.confirm(`Disable “${sensor.display_name}”? Future evidence will be rejected immediately; retained evidence and audit history remain.`)) return;
    void performAction(`disable:${sensor.id}`, () => api.disableRuntimeSensor(sensor.id));
  }

  function deleteSensor(sensor: RuntimeSensorHealthItem) {
    if (!window.confirm(`Delete the disabled sender “${sensor.display_name}”? Future evidence remains blocked and retained evidence and key history remain.`)) return;
    void performAction(`delete:${sensor.id}`, () => api.deleteRuntimeSensor(sensor.id));
  }

  if (!health && loading) return <section className="panel runtime-sensor-loading"><LoadingStatus label="Loading runtime evidence coverage…" detail="Checking reporting, continuity and processing independently." /></section>;
  if (!health) return <section className="panel runtime-sensor-load-error" role="alert"><CircleAlert aria-hidden="true" /><div><strong>Runtime evidence coverage is unavailable</strong><p>{error ?? "The health snapshot could not be loaded."}</p><button type="button" className="secondary-action" onClick={() => setRetryVersion((value) => value + 1)}><RefreshCw aria-hidden="true" />Try again</button></div></section>;
  return <RuntimeSensorCoverageView
    health={health}
    refreshing={loading}
    refreshError={error}
    onRetry={() => setRetryVersion((value) => value + 1)}
    onViewDetections={onViewDetections}
    canWrite={canWrite}
    onStartEnrollment={() => { setShowEnrollment(true); setCreatedEnrollment(null); setActionError(null); }}
    onRevokeEnrollment={revokeEnrollment}
    onDisableSensor={disableSensor}
    onDeleteSensor={deleteSensor}
    busyAction={busyAction}
    actionError={actionError}
    administration={showEnrollment ? <EnrollmentAdministration assets={assets} created={createdEnrollment} busy={busyAction === "create"} onCreate={createEnrollment} onClose={closeEnrollment} /> : null}
  />;
}
