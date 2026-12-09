import {
  Activity,
  AppWindow,
  Bot,
  Boxes,
  BrainCircuit,
  Bug,
  Check,
  ChevronLeft,
  ChevronRight,
  ClipboardList,
  CircleAlert,
  CircleCheck,
  CircleHelp,
  Clock3,
  CloudCog,
  Code2,
  Copy,
  Database,
  Download,
  ExternalLink,
  FileCode2,
  Filter,
  Fingerprint,
  Gauge,
  GitBranch,
  History,
  LayoutDashboard,
  Link2,
  ListFilter,
  Menu,
  MessageSquareText,
  Moon,
  Mountain,
  Network,
  PanelLeftClose,
  Package,
  PackageCheck,
  Plus,
  Power,
  RefreshCw,
  Search,
  ServerCog,
  ShieldCheck,
  Sparkles,
  Sun,
  Trash2,
  UserCheck,
  UserRound,
  Waypoints,
  X,
  Zap,
  type LucideIcon,
} from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { api, ApiError, type ConnectionCatalog } from "./api";
import { SharedAwsPilot } from "./SharedAwsPilot";
import { SharedGcpPilot } from "./SharedGcpPilot";
import { SharedGoogleWorkspacePilot } from "./SharedGoogleWorkspacePilot";
import { SharedMicrosoftPilot } from "./SharedMicrosoftPilot";
import { SharedGitHubPilot } from "./SharedGitHubPilot";
import { SharedAzureReposPilot } from "./SharedAzureReposPilot";
import { GOOGLE_WORKSPACE_AUDIT_SCOPE } from "./sharedGoogleWorkspaceOnboarding";
import { GitHubSetupStep } from "./GitHubSetupStep";
import { githubConnectionPresentation } from "./githubConnectionPresentation";
import { connectionActionAvailable, connectionOnboardingPath, type ConnectionJourneyPhase } from "./connectionOnboarding";
import { ConnectionJourney, ConnectionOnboardingWizard } from "./ConnectionOnboardingWizard";
import { ConnectorLoadingState, EvidenceScopePicker } from "./ConnectorUi";
import {
  completedRunningConnectionIds,
  markConnectionOperationRunning,
  runningConnectionOperations,
  type ConnectionOperationKind,
  type RunningConnectionOperation,
} from "./connectionMonitoring";
import { waitForAcceptedOperation } from "./connectionPolling";
import { collectionResult, collectionResultsChanged, connectionCollectionStatus, selectedCollectionKinds, type ConnectionCollectionKind } from "./connectionCollections";
import { getConnectionProgress, type ConnectionProgressStepState } from "./connectionProgress";
import { githubSourceCollectionCounts, githubSourceCollectionProgress } from "./githubSourceCollectionProgress";
import { collectionDiagnostic, noDeploymentExplanation } from "./collectionDiagnostics";
import {
  inventoryCategory,
  inventoryCategoryCount,
  inventoryCategoryForKind,
  inventoryKinds,
  type InventoryCategory,
} from "./inventory";
import {
  AI_APPLICATION_DISCOVERY_LABEL,
  closeDrawerTransition,
  drawerTabTransition,
  inventoryQuery,
  navigationFromUrl,
  navigationUrl,
  openDrawerTransition,
  queryWith,
  withoutDrawer,
  type DrawerKind,
  type NavigationLocation,
  type Page,
} from "./navigation";
import { applicableDetectionEvaluations, inventoryEvidenceSummary } from "./presentation";
import {
  activeInvestigationForDetection,
  availableSupportingDetections,
  filterInvestigations,
  investigationEventPresentation,
} from "./investigationCasework";
import { buildRuntimeInvestigationPacket } from "./runtimeInvestigation";
import { applyTheme, currentTheme, nextTheme, type Theme } from "./theme";
import type { DeploymentMode } from "./deploymentStatus";
import { WorkspaceUpdateNotice } from "./WorkspaceUpdateNotice";
import type {
  Asset,
  AssetDetail,
  AssetPage,
  AwsConnectionCreate,
  AzureConnectionCreate,
  AzureReposConnectionCreate,
  AzureSetupLaunch,
  EntraConnectionCreate,
  GcpConnectionCreate,
  GcpSetupLaunch,
  GitHubConnectionCreate,
  GoogleWorkspaceConnectionCreate,
  CodeToCloudDeployment,
  CodeToCloudObservation,
  Connection,
  ConnectionValidationResult,
  Coverage,
  Finding,
  FindingDetail,
  FindingSeverity,
  FindingSummary,
  Issue,
  IssueDetail,
  IssueEvaluation,
  IssueSummary,
  InvestigationPriority,
  InvestigationStatus,
  Relationship,
  RuntimeActivity,
  RuntimeActivityDetail,
  RuntimeActivitySummary,
  RuntimeSessionDetail,
  RuntimeSessionSummary,
  RuntimeDetection,
  RuntimeDetectionDetail,
  RuntimeDetectionEvaluation,
  RuntimeDetectionSummary,
  RuntimeInvestigation,
  RuntimeInvestigationDetail,
  RuntimeInvestigationSummary,
  Summary,
  Vulnerability,
  VulnerabilityDetail,
  VulnerabilityImportJob,
  VulnerabilitySummary,
} from "./types";

type DetailTab = "overview" | "relationships" | "evidence";
type FindingDetailTab = "overview" | "evidence" | "history";
type IssueDetailTab = "overview" | "path" | "evidence";
type VulnerabilityDetailTab = "overview" | "evidence" | "sources";
type DetectionDetailTab = "overview" | "investigation" | "evidence";
type InvestigationDetailTab = "overview" | "detections" | "history";
type ConnectionProvider = Connection["provider"];
type FilterNavigation = {
  values: Readonly<Record<string, string>>;
  set: (
    key: string,
    value: string,
    defaultValue?: string,
    mode?: "push" | "replace",
  ) => void;
  clear: (keys: string[]) => void;
  update: (
    values: Readonly<Record<string, string | null | undefined>>,
    mode?: "push" | "replace",
  ) => void;
};

const KIND_META: Record<string, { label: string; plural: string; icon: LucideIcon; color: string }> = {
  ai_agent: { label: "AI agent", plural: "AI agents", icon: Bot, color: "coral" },
  ai_application: { label: "AI application", plural: "AI applications", icon: AppWindow, color: "blue" },
  ai_model: { label: "AI model", plural: "AI models", icon: BrainCircuit, color: "violet" },
  model_artifact: { label: "Model artifact", plural: "Model artifacts", icon: PackageCheck, color: "violet" },
  mcp_server: { label: "MCP server", plural: "MCP servers", icon: ServerCog, color: "teal" },
  ai_tool: { label: "AI tool", plural: "AI tools", icon: Zap, color: "amber" },
  ai_guardrail: { label: "Guardrail", plural: "Guardrails", icon: ShieldCheck, color: "green" },
  ai_framework: { label: "AI framework", plural: "AI frameworks", icon: Boxes, color: "blue" },
  ai_pipeline: { label: "AI pipeline", plural: "AI pipelines", icon: GitBranch, color: "blue" },
  ai_datastore: { label: "AI datastore", plural: "AI datastores", icon: Database, color: "green" },
  ai_workload: { label: "AI workload", plural: "AI workloads", icon: Activity, color: "coral" },
  code_repository: { label: "Code repository", plural: "Code repositories", icon: Code2, color: "slate" },
  cloud_resource: { label: "Cloud resource", plural: "Cloud resources", icon: CloudCog, color: "blue" },
  identity: { label: "Identity", plural: "Identities", icon: Fingerprint, color: "violet" },
  application_endpoint: { label: "Application endpoint", plural: "Application endpoints", icon: Link2, color: "teal" },
  software_component: { label: "Software component", plural: "Software components", icon: Package, color: "amber" },
};

const CONNECTION_PROVIDER_LABELS: Record<ConnectionProvider, string> = {
  aws: "Amazon Web Services",
  azure: "Microsoft Azure",
  azure_repos: "Azure Repos",
  entra: "Microsoft Entra",
  gcp: "Google Cloud",
  github: "GitHub",
  google_workspace: "Google Workspace",
};

const CONNECTION_PROVIDER_ICONS: Record<ConnectionProvider, string> = {
  aws: "/provider-icons/aws.svg",
  azure: "/provider-icons/azure.svg",
  azure_repos: "/provider-icons/azure-repos.svg",
  entra: "/provider-icons/entra.svg",
  gcp: "/provider-icons/gcp.svg",
  github: "/provider-icons/github.svg",
  google_workspace: "/provider-icons/google-workspace.svg",
};

function ConnectionProviderIcon({ provider }: { provider: ConnectionProvider }) {
  return <span
    className={`connection-provider-icon ${provider}`}
    role="img"
    aria-label={CONNECTION_PROVIDER_LABELS[provider]}
    title={CONNECTION_PROVIDER_LABELS[provider]}
  >
    <img src={CONNECTION_PROVIDER_ICONS[provider]} alt="" aria-hidden="true" />
  </span>;
}

const FALLBACK_META = { label: "Resource", plural: "Resources", icon: Boxes, color: "slate" };

function meta(kind: string) {
  return KIND_META[kind] ?? {
    ...FALLBACK_META,
    label: titleCase(kind),
    plural: titleCase(kind),
  };
}

function titleCase(value: string) {
  return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function shortKey(value: string) {
  const pieces = value.split(":");
  return pieces.at(-1)?.replaceAll("-", " ") ?? value;
}

function formatTime(value: string) {
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(new Date(value));
}

type GitHubSetupReturn = {
  connectionId: string;
  state: "succeeded" | "failed";
  detail?: string;
};

type EntraSetupReturn = {
  connectionId: string;
  state: "succeeded" | "failed";
  detail?: string;
};

type AzureReposSetupReturn = {
  connectionId: string;
  state: "select" | "failed";
};

function readGitHubSetupReturn(): GitHubSetupReturn | null {
  const query = new URLSearchParams(window.location.search);
  const connectionId = query.get("connection_id") ?? "";
  const state = query.get("github_setup");
  if (state !== "succeeded" && state !== "failed") return null;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(connectionId)) return null;
  return { connectionId, state, detail: query.get("detail")?.slice(0, 500) || undefined };
}

function readEntraSetupReturn(): EntraSetupReturn | null {
  const query = new URLSearchParams(window.location.search);
  const connectionId = query.get("connection_id") ?? "";
  const state = query.get("entra_setup");
  if (state !== "succeeded" && state !== "failed") return null;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(connectionId)) return null;
  return { connectionId, state, detail: microsoftConsentFailureDetail("Entra", query.get("reason")) };
}

function readAzureReposSetupReturn(): AzureReposSetupReturn | null {
  const query = new URLSearchParams(window.location.search);
  const connectionId = query.get("connection_id") ?? "";
  const state = query.get("azure_repos_setup");
  if (state !== "select" && state !== "failed") return null;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(connectionId)) return null;
  return { connectionId, state };
}

function microsoftConsentFailureDetail(provider: "Entra", reason: string | null) {
  if (!reason) return undefined;
  if (reason === "access_denied") return "Microsoft reported that administrator consent was cancelled or denied.";
  if (reason === "tenant_mismatch") return "Microsoft returned a different tenant from the one recorded in this connection plan.";
  if (reason === "consent_not_granted") return "Microsoft returned without confirming administrator consent.";
  if (reason === "application_token_unavailable") return "Microsoft returned successfully, but Denali could not mint an application token for this Entra tenant. Confirm the disclosed Graph application permissions were granted.";
  return `Microsoft rejected the ${provider} consent request. Launch consent again and review Microsoft’s message.`;
}

function App({ canWrite = true, accountControls, profilePage, deploymentMode = null, onRefreshAccess }: { canWrite?: boolean; accountControls?: ReactNode; profilePage?: ReactNode; deploymentMode?: DeploymentMode | null; onRefreshAccess?: () => void }) {
  const [entraSetupReturn] = useState(readEntraSetupReturn);
  const [githubSetupReturn] = useState(readGitHubSetupReturn);
  const [azureReposSetupReturn] = useState(readAzureReposSetupReturn);
  const [navigation, setNavigation] = useState<NavigationLocation>(() =>
    navigationFromUrl(window.location.href),
  );
  const page = navigation.page;
  const [summary, setSummary] = useState<Summary | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [coverage, setCoverage] = useState<Coverage[]>([]);
  const [connections, setConnections] = useState<Connection[]>([]);
  const connectionsRef = useRef<Connection[]>([]);
  const [findingSummary, setFindingSummary] = useState<FindingSummary | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [vulnerabilitySummary, setVulnerabilitySummary] = useState<VulnerabilitySummary | null>(null);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [issueSummary, setIssueSummary] = useState<IssueSummary | null>(null);
  const [issues, setIssues] = useState<Issue[]>([]);
  const [issueEvaluations, setIssueEvaluations] = useState<IssueEvaluation[]>([]);
  const [deployments, setDeployments] = useState<CodeToCloudDeployment[]>([]);
  const [codeToCloudObservations, setCodeToCloudObservations] = useState<CodeToCloudObservation[]>([]);
  const [activitySummary, setActivitySummary] = useState<RuntimeActivitySummary | null>(null);
  const [activities, setActivities] = useState<RuntimeActivity[]>([]);
  const [runtimeSessions, setRuntimeSessions] = useState<RuntimeSessionSummary[]>([]);
  const [detectionSummary, setDetectionSummary] = useState<RuntimeDetectionSummary | null>(null);
  const [detections, setDetections] = useState<RuntimeDetection[]>([]);
  const [detectionEvaluations, setDetectionEvaluations] = useState<RuntimeDetectionEvaluation[]>([]);
  const [includeActivityFixtures, setIncludeActivityFixtures] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [connectionMonitorError, setConnectionMonitorError] = useState<string | null>(null);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [refreshVersion, setRefreshVersion] = useState(0);
  const [caseworkVersion, setCaseworkVersion] = useState(0);
  const [theme, setTheme] = useState<Theme>(currentTheme);

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    const initial = navigationFromUrl(window.location.href);
    const canonical = navigationUrl(initial.page, initial.query);
    const overlayParent = initial.drawer
      ? navigationUrl(initial.page, withoutDrawer(initial.query))
      : undefined;
    window.history.replaceState(
      {
        ...window.history.state,
        denali: true,
        page: initial.page,
        overlayDepth: Number(window.history.state?.overlayDepth) || 0,
        overlayParent,
      },
      "",
      canonical,
    );
    setNavigation(initial);

    const handlePopState = () => {
      setNavigation(navigationFromUrl(window.location.href));
      setSidebarOpen(false);
    };

    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, []);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [
        summaryResult,
        connectionsResult,
        assetsResult,
        coverageResult,
        findingSummaryResult,
        findingsResult,
        vulnerabilitySummaryResult,
        vulnerabilitiesResult,
        issueSummaryResult,
        issuesResult,
        issueEvaluationsResult,
        deploymentsResult,
        codeToCloudObservationsResult,
        activitySummaryResult,
        activityResult,
        runtimeSessionsResult,
        detectionSummaryResult,
        detectionsResult,
        detectionEvaluationsResult,
      ] = await Promise.all([
        api.summary(),
        api.connections(),
        api.assets({ category: "ai", limit: 500 }),
        api.coverage(),
        api.findingSummary(),
        api.findings(),
        api.vulnerabilitySummary(),
        api.vulnerabilities(),
        api.issueSummary(),
        api.issues(),
        api.issueEvaluations(),
        api.codeToCloudDeployments(),
        api.codeToCloudObservations(),
        api.activitySummary(),
        api.activity(),
        api.runtimeSessions(),
        api.detectionSummary(),
        api.detections(),
        api.detectionEvaluations(),
      ]);
      setSummary(summaryResult);
      connectionsRef.current = connectionsResult.items;
      setConnections(connectionsResult.items);
      setAssets(assetsResult.items);
      setCoverage(coverageResult.items);
      setFindingSummary(findingSummaryResult);
      setFindings(findingsResult.items);
      setVulnerabilitySummary(vulnerabilitySummaryResult);
      setVulnerabilities(vulnerabilitiesResult.items);
      setIssueSummary(issueSummaryResult);
      setIssues(issuesResult.items);
      setIssueEvaluations(issueEvaluationsResult.items);
      setDeployments(deploymentsResult.items);
      setCodeToCloudObservations(codeToCloudObservationsResult.items);
      setActivitySummary(activitySummaryResult);
      setActivities(activityResult.items);
      setRuntimeSessions(runtimeSessionsResult.items);
      setDetectionSummary(detectionSummaryResult);
      setDetections(detectionsResult.items);
      setDetectionEvaluations(detectionEvaluationsResult.items);
      setIncludeActivityFixtures(false);
      setRefreshVersion((version) => version + 1);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to reach the Denali API");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const fetchDetectionData = useCallback(
    () => Promise.all([
      api.detectionSummary(),
      api.detections(),
      api.detectionEvaluations(),
    ]),
    [],
  );

  useEffect(() => {
    if (loading || page !== "detections") return;
    let cancelled = false;
    let requestInFlight = false;
    const refresh = async () => {
      if (requestInFlight || document.visibilityState === "hidden") return;
      requestInFlight = true;
      try {
        const [summaryResult, detectionsResult, evaluationsResult] = await fetchDetectionData();
        if (!cancelled) {
          setDetectionSummary(summaryResult);
          setDetections(detectionsResult.items);
          setDetectionEvaluations(evaluationsResult.items);
        }
      } catch {
        // Retain the last trustworthy result. The normal page refresh remains the explicit retry.
      } finally {
        requestInFlight = false;
      }
    };
    const timer = window.setInterval(() => void refresh(), 5000);
    const refreshWhenVisible = () => {
      if (document.visibilityState === "visible") void refresh();
    };
    window.addEventListener("focus", refreshWhenVisible);
    document.addEventListener("visibilitychange", refreshWhenVisible);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      window.removeEventListener("focus", refreshWhenVisible);
      document.removeEventListener("visibilitychange", refreshWhenVisible);
    };
  }, [fetchDetectionData, loading, page]);

  const hasRunningConnection = connections.some(
    (connection) => connection.validation_state === "running"
      || connection.evidence_collection_state === "running"
      || connection.source_collection_state === "running"
      || connection.deployment_collection_state === "running"
      || connection.runtime_collection_state === "running",
  );

  useEffect(() => {
    if (!hasRunningConnection) return;
    let cancelled = false;
    let requestInFlight = false;

    const refreshConnections = async () => {
      if (requestInFlight) return;
      requestInFlight = true;
      try {
        const result = await api.connections();
        if (!cancelled) {
          const completedConnectionIds = completedRunningConnectionIds(connectionsRef.current, result.items);
          connectionsRef.current = result.items;
          setConnections(result.items);
          setConnectionMonitorError(null);
          if (completedConnectionIds.length > 0) await loadAll();
        }
      } catch (cause) {
        if (!cancelled) {
          setConnectionMonitorError(cause instanceof Error ? cause.message : "Unable to refresh connection status");
        }
      } finally {
        requestInFlight = false;
      }
    };

    void refreshConnections();
    const timer = window.setInterval(() => void refreshConnections(), 2000);
    const refreshWhenVisible = () => {
      if (document.visibilityState === "visible") void refreshConnections();
    };
    window.addEventListener("focus", refreshWhenVisible);
    document.addEventListener("visibilitychange", refreshWhenVisible);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      window.removeEventListener("focus", refreshWhenVisible);
      document.removeEventListener("visibilitychange", refreshWhenVisible);
    };
  }, [hasRunningConnection, loadAll]);

  const handleConnectionOperationAccepted = useCallback((connectionId: string, kind: ConnectionOperationKind) => {
    const updated = markConnectionOperationRunning(connectionsRef.current, connectionId, kind);
    connectionsRef.current = updated;
    setConnections(updated);
    setConnectionMonitorError(null);
  }, []);

  useEffect(() => {
    if (!entraSetupReturn && !githubSetupReturn && !azureReposSetupReturn) return;
    commitNavigation(
      "connections",
      { connection: (entraSetupReturn ?? githubSetupReturn ?? azureReposSetupReturn)!.connectionId },
      "replace",
    );
  }, [entraSetupReturn, githubSetupReturn, azureReposSetupReturn]);

  const loadRuntimeActivity = useCallback(async (includeFixtures: boolean) => {
    setError(null);
    try {
      const [summaryResult, activityResult] = await Promise.all([
        api.activitySummary(includeFixtures),
        api.activity(includeFixtures),
      ]);
      setActivitySummary(summaryResult);
      setActivities(activityResult.items);
      setIncludeActivityFixtures(includeFixtures);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load runtime activity");
    }
  }, []);

  const includeFixturesFromUrl = navigation.query.fixtures === "1";

  useEffect(() => {
    if (loading || includeActivityFixtures === includeFixturesFromUrl) return;
    void loadRuntimeActivity(includeFixturesFromUrl);
  }, [includeActivityFixtures, includeFixturesFromUrl, loadRuntimeActivity, loading]);

  function toggleActivityFixtures() {
    updateQuery({ fixtures: includeFixturesFromUrl ? null : "1" }, "push");
  }

  function selectConnection(id: string, mode: "push" | "replace" = "push") {
    updateQuery({ connection: id || null, new: null, provider: null, manage: null, onboarding: null }, mode);
  }

  function showConnectionCreate(visible: boolean) {
    updateQuery(
      visible ? { new: "1", manage: null, onboarding: null } : { new: null, provider: null, manage: null, onboarding: null },
      "push",
    );
  }

  function navigate(next: Page) {
    if (next !== page || Object.keys(navigation.query).length > 0) {
      commitNavigation(next, {}, "push");
    }
    setSidebarOpen(false);
  }

  function openInventory(kind: unknown = "all") {
    commitNavigation("inventory", inventoryQuery(kind), "push");
    setSidebarOpen(false);
  }

  function commitNavigation(
    nextPage: Page,
    query: Readonly<Record<string, string>>,
    mode: "push" | "replace",
    state: object = {},
  ) {
    const nextUrl = navigationUrl(nextPage, query);
    const nextState = { denali: true, page: nextPage, overlayDepth: 0, ...state };
    if (mode === "push") window.history.pushState(nextState, "", nextUrl);
    else window.history.replaceState(nextState, "", nextUrl);
    setNavigation(navigationFromUrl(new URL(nextUrl, window.location.origin)));
  }

  function updateQuery(
    updates: Readonly<Record<string, string | null | undefined>>,
    mode: "push" | "replace" = "push",
  ) {
    const nextQuery = queryWith(navigation.query, updates);
    if (navigationUrl(page, nextQuery) === navigationUrl(page, navigation.query)) return;
    commitNavigation(page, nextQuery, mode, {
      overlayDepth: Number(window.history.state?.overlayDepth) || 0,
      overlayParent: window.history.state?.overlayParent,
    });
  }

  function openDrawer(kind: DrawerKind, id: string) {
    const transition = openDrawerTransition(navigation, window.history.state, kind, id);
    commitNavigation(transition.page, transition.query, transition.mode, transition.state);
  }

  function setDrawerTab(tab: string) {
    const transition = drawerTabTransition(navigation, window.history.state, tab);
    if (transition) commitNavigation(transition.page, transition.query, transition.mode, transition.state);
  }

  function closeDrawer() {
    const transition = closeDrawerTransition(navigation, window.history.state);
    if ("delta" in transition) {
      window.history.go(transition.delta);
      return;
    }
    commitNavigation(transition.page, transition.query, transition.mode, transition.state);
  }

  const filterNavigation: FilterNavigation = {
    values: navigation.query,
    set(key, value, defaultValue = "", mode = "push") {
      updateQuery({ [key]: value === defaultValue ? null : value }, mode);
    },
    clear(keys) {
      updateQuery(Object.fromEntries(keys.map((key) => [key, null])), "push");
    },
    update(values, mode = "push") {
      updateQuery(values, mode);
    },
  };
  const selectedAssetId =
    navigation.drawer?.kind === "asset" ? navigation.drawer.id : null;
  const selectedFindingId =
    navigation.drawer?.kind === "finding" ? navigation.drawer.id : null;
  const selectedVulnerabilityId =
    navigation.drawer?.kind === "vulnerability" ? navigation.drawer.id : null;
  const selectedIssueId =
    navigation.drawer?.kind === "issue" ? navigation.drawer.id : null;
  const selectedActivityId =
    navigation.drawer?.kind === "activity" ? navigation.drawer.id : null;
  const selectedSessionKey =
    navigation.drawer?.kind === "session" ? navigation.drawer.id : null;
  const selectedDetectionId =
    navigation.drawer?.kind === "detection" ? navigation.drawer.id : null;
  const selectedInvestigationId =
    navigation.drawer?.kind === "investigation" ? navigation.drawer.id : null;
  const runningOperations = runningConnectionOperations(connections);
  const visibleRunningOperations = page === "connections"
    ? runningOperations.filter(({ connection }) => connection.id !== (navigation.query.connection ?? connections[0]?.id))
    : runningOperations;

  return (
    <div className="app-shell">
      {/* Shared app switcher paused; restore with the index.html script and CSS rail width. */}
      <Sidebar page={page} onNavigate={navigate} open={sidebarOpen} />
      {sidebarOpen && <button className="sidebar-scrim" aria-label="Close menu" onClick={() => setSidebarOpen(false)} />}

      <main className="main-shell">
        <Topbar
          page={page}
          theme={theme}
          onMenu={() => setSidebarOpen(true)}
          onRefresh={() => { onRefreshAccess?.(); void loadAll(); }}
          onToggleTheme={() => setTheme((value) => nextTheme(value))}
          accountControls={accountControls}
        />
        <div className="workspace">
          <WorkspaceUpdateNotice mode={deploymentMode} />
          {(visibleRunningOperations.length > 0 || connectionMonitorError) && <ConnectionBackgroundStatus
            operations={visibleRunningOperations}
            pollingError={connectionMonitorError}
            onOpen={(connectionId) => commitNavigation("connections", { connection: connectionId }, "push")}
          />}
          {page === "profile" ? (
            profilePage ?? <ProfileUnavailable />
          ) : error ? (
            <ErrorState message={error} onRetry={loadAll} />
          ) : loading || !summary ? (
            page === "connections" ? <ConnectorLoadingState label="Loading your connections…" detail="Preparing access status, setup options and saved evidence for this workspace." /> : <LoadingState />
          ) : page === "dashboard" ? (
            <Dashboard
              summary={summary}
              assets={assets}
              coverage={coverage}
              issues={issues}
              findingSummary={findingSummary ?? { total: 0, by_state: {}, open_by_severity: {} }}
              detectionSummary={detectionSummary ?? { total: 0, by_state: {}, open_by_severity: {} }}
              vulnerabilitySummary={vulnerabilitySummary ?? {
                total: 0,
                by_state: {},
                open_vulnerability_ids: 0,
                open_by_severity: {},
                open_by_fix_state: {},
                open_by_exploit_state: {},
              }}
              activitySummary={activitySummary ?? { total: 0, last_24h: 0, providers: 0, failures: 0, fixture_total: 0, by_category: {} }}
              activities={activities}
              deployments={deployments}
              onOpenAsset={(id) => openDrawer("asset", id)}
              onOpenIssue={(id) => openDrawer("issue", id)}
              onViewInventory={openInventory}
              onViewSources={() => navigate("sources")}
              onNavigate={navigate}
            />
            ) : page === "connections" ? (
            <ConnectionsPage connections={connections} selectedId={navigation.query.connection} showCreate={navigation.query.new === "1" || Boolean(navigation.query.onboarding)} navigation={filterNavigation} onSelect={selectConnection} onShowCreate={showConnectionCreate} onChanged={loadAll} onOperationAccepted={handleConnectionOperationAccepted} entraSetupReturn={entraSetupReturn} githubSetupReturn={githubSetupReturn} azureReposSetupReturn={azureReposSetupReturn} canWrite={canWrite} temporaryReadOnly={deploymentMode === "canary"} />
          ) : page === "inventory" ? (
            <Inventory
              summary={summary}
              navigation={filterNavigation}
              onOpenAsset={(id) => openDrawer("asset", id)}
              refreshVersion={refreshVersion}
            />
          ) : page === "shadowAi" ? (
            <ShadowAiPage
              assets={assets}
              activities={activities}
              coverage={coverage}
              navigation={filterNavigation}
              onOpenAsset={(id) => openDrawer("asset", id)}
              onOpenActivity={(id) => openDrawer("activity", id)}
            />
          ) : page === "findings" ? (
            <Findings
              summary={findingSummary ?? { total: 0, by_state: {}, open_by_severity: {} }}
              findings={findings}
              navigation={filterNavigation}
              onOpenFinding={(id) => openDrawer("finding", id)}
            />
          ) : page === "vulnerabilities" ? (
            <Vulnerabilities
              summary={vulnerabilitySummary ?? {
                total: 0,
                by_state: {},
                open_vulnerability_ids: 0,
                open_by_severity: {},
                open_by_fix_state: {},
                open_by_exploit_state: {},
              }}
              vulnerabilities={vulnerabilities}
              coverage={coverage}
              assets={assets}
              canWrite={canWrite}
              navigation={filterNavigation}
              onOpenVulnerability={(id) => openDrawer("vulnerability", id)}
              onChanged={loadAll}
            />
          ) : page === "issues" ? (
            <Issues
              summary={issueSummary ?? { total: 0, by_state: {}, open_by_severity: {} }}
              issues={issues}
              evaluations={issueEvaluations}
              navigation={filterNavigation}
              onOpenIssue={(id) => openDrawer("issue", id)}
            />
          ) : page === "codeToCloud" ? (
            <CodeToCloud
              deployments={deployments}
              observations={codeToCloudObservations}
              coverage={coverage}
              onOpenAsset={(id) => openDrawer("asset", id)}
              onOpenFinding={(id) => openDrawer("finding", id)}
              onOpenVulnerability={(id) => openDrawer("vulnerability", id)}
            />
          ) : page === "runtime" ? (
            <RuntimeActivityPage
              summary={activitySummary ?? { total: 0, last_24h: 0, providers: 0, failures: 0, fixture_total: 0, by_category: {} }}
              activities={activities}
              sessions={runtimeSessions}
              coverage={coverage}
              includeFixtures={includeActivityFixtures}
              navigation={filterNavigation}
              onToggleFixtures={toggleActivityFixtures}
              onOpenActivity={(id) => openDrawer("activity", id)}
              onOpenSession={(id) => openDrawer("session", id)}
            />
          ) : page === "detections" ? (
            <RuntimeDetectionsPage
              summary={detectionSummary ?? { total: 0, by_state: {}, open_by_severity: {} }}
              detections={detections}
              evaluations={detectionEvaluations}
              coverage={coverage}
              navigation={filterNavigation}
              onOpenDetection={(id) => openDrawer("detection", id)}
            />
          ) : page === "investigations" ? (
            <InvestigationsPage
              navigation={filterNavigation}
              refreshVersion={caseworkVersion}
              onOpenInvestigation={(id) => openDrawer("investigation", id)}
            />
          ) : (
            <Sources coverage={coverage} />
          )}
        </div>
      </main>

      {selectedAssetId && (
        <ResourceDrawer
          assetId={selectedAssetId}
          tab={(navigation.drawer?.tab ?? "overview") as DetailTab}
          onTab={setDrawerTab}
          onClose={closeDrawer}
          onOpenAsset={(id) => openDrawer("asset", id)}
          onOpenActivity={(activityId) => {
            openDrawer("activity", activityId);
          }}
          onUpdated={loadAll}
          canWrite={canWrite}
        />
      )}
      {selectedInvestigationId && (
        <InvestigationDrawer
          investigationId={selectedInvestigationId}
          detections={detections}
          tab={(navigation.drawer?.tab ?? "overview") as InvestigationDetailTab}
          onTab={setDrawerTab}
          onClose={closeDrawer}
          onOpenDetection={(detectionId) => openDrawer("detection", detectionId)}
          onChanged={() => setCaseworkVersion((version) => version + 1)}
          canWrite={canWrite}
        />
      )}
      {selectedFindingId && (
        <FindingDrawer
          findingId={selectedFindingId}
          tab={(navigation.drawer?.tab ?? "overview") as FindingDetailTab}
          onTab={setDrawerTab}
          onClose={closeDrawer}
        />
      )}
      {selectedIssueId && (
        <IssueDrawer issueId={selectedIssueId} tab={(navigation.drawer?.tab ?? "overview") as IssueDetailTab} onTab={setDrawerTab} onClose={closeDrawer} />
      )}
      {selectedVulnerabilityId && (
        <VulnerabilityDrawer
          vulnerabilityId={selectedVulnerabilityId}
          tab={(navigation.drawer?.tab ?? "overview") as VulnerabilityDetailTab}
          onTab={setDrawerTab}
          onClose={closeDrawer}
          onOpenAsset={(assetId) => {
            openDrawer("asset", assetId);
          }}
        />
      )}
      {selectedActivityId && (
        <RuntimeActivityDrawer
          activityId={selectedActivityId}
          tab={(navigation.drawer?.tab ?? "overview") as "overview" | "evidence"}
          onTab={setDrawerTab}
          onClose={closeDrawer}
          onOpenAsset={(assetId) => {
            openDrawer("asset", assetId);
          }}
        />
      )}
      {selectedSessionKey && (
        <RuntimeSessionDrawer
          sessionKey={selectedSessionKey}
          onClose={closeDrawer}
          onOpenActivity={(activityId) => {
            openDrawer("activity", activityId);
          }}
        />
      )}
      {selectedDetectionId && (
        <RuntimeDetectionDrawer
          detectionId={selectedDetectionId}
          evaluations={detectionEvaluations}
          tab={(navigation.drawer?.tab ?? "overview") as DetectionDetailTab}
          onTab={setDrawerTab}
          onClose={closeDrawer}
          canWrite={canWrite}
          onOpenActivity={(activityId) => {
            openDrawer("activity", activityId);
          }}
          onOpenAsset={(assetId) => {
            openDrawer("asset", assetId);
          }}
          onOpenInvestigation={(investigationId) => {
            setCaseworkVersion((version) => version + 1);
            openDrawer("investigation", investigationId);
          }}
        />
      )}
    </div>
  );
}

function Sidebar({ page, onNavigate, open }: { page: Page; onNavigate: (page: Page) => void; open: boolean }) {
  return (
    <aside className={`sidebar ${open ? "sidebar--open" : ""}`}>
      <div className="brand">
        <span className="brand-mark"><Mountain size={24} strokeWidth={2.3} /></span>
        <span><strong>Denali</strong><small>AI Security</small></span>
      </div>

      <nav className="nav-stack" aria-label="Primary navigation">
        <NavButton active={page === "dashboard"} icon={LayoutDashboard} label="Overview" onClick={() => onNavigate("dashboard")} />
        <NavButton active={page === "connections"} icon={CloudCog} label="Connections" onClick={() => onNavigate("connections")} />
        <p className="nav-heading">DISCOVER</p>
        <NavButton active={page === "inventory"} icon={Boxes} label="Inventory" onClick={() => onNavigate("inventory")} />
        <NavButton active={page === "shadowAi"} icon={AppWindow} label={AI_APPLICATION_DISCOVERY_LABEL} onClick={() => onNavigate("shadowAi")} />
        <NavButton active={page === "codeToCloud"} icon={CloudCog} label="Code to cloud" onClick={() => onNavigate("codeToCloud")} />
        <p className="nav-heading">ASSESS</p>
        <NavButton active={page === "findings"} icon={CircleAlert} label="Posture findings" onClick={() => onNavigate("findings")} />
        <NavButton active={page === "vulnerabilities"} icon={Bug} label="Vulnerabilities" onClick={() => onNavigate("vulnerabilities")} />
        <NavButton active={page === "issues"} icon={Network} label="Issues & paths" onClick={() => onNavigate("issues")} />
        <p className="nav-heading">MONITOR</p>
        <NavButton active={page === "runtime"} icon={Activity} label="Runtime activity" onClick={() => onNavigate("runtime")} />
        <NavButton active={page === "detections"} icon={Gauge} label="Detections" onClick={() => onNavigate("detections")} />
        <NavButton active={page === "investigations"} icon={ClipboardList} label="Investigations" onClick={() => onNavigate("investigations")} />
        <p className="nav-heading">DATA</p>
        <NavButton active={page === "sources"} icon={Waypoints} label="Sources & coverage" onClick={() => onNavigate("sources")} />
        <p className="nav-heading">ACCOUNT</p>
        <NavButton active={page === "profile"} icon={UserRound} label="Profile & organization" onClick={() => onNavigate("profile")} />
      </nav>

      <div className="sidebar-footer">
        <div className="preview-chip"><Sparkles size={14} /> Community Edition</div>
        <p>Evidence-led AI security</p>
        <span className="open-source-label"><FileCode2 size={15} /> Apache 2.0 · Open source</span>
      </div>
    </aside>
  );
}

function NavButton({
  active = false,
  icon: Icon,
  label,
  badge,
  disabled = false,
  onClick,
}: {
  active?: boolean;
  icon: LucideIcon;
  label: string;
  badge?: string;
  disabled?: boolean;
  onClick?: () => void;
}) {
  return (
    <button className={`nav-button ${active ? "is-active" : ""}`} disabled={disabled} onClick={onClick}>
      <Icon size={18} />
      <span>{label}</span>
      {badge && <small>{badge}</small>}
    </button>
  );
}

function Topbar({
  page,
  theme,
  onMenu,
  onRefresh,
  onToggleTheme,
  accountControls,
}: {
  page: Page;
  theme: Theme;
  onMenu: () => void;
  onRefresh: () => void;
  onToggleTheme: () => void;
  accountControls?: ReactNode;
}) {
  const titles: Record<Page, { eyebrow: string; title: string }> = {
    dashboard: { eyebrow: "Command center", title: "Denali Brief" },
    connections: { eyebrow: "Setup", title: "Connections" },
    inventory: { eyebrow: "Discovery", title: "AI inventory" },
    shadowAi: { eyebrow: "Discovery", title: AI_APPLICATION_DISCOVERY_LABEL },
    findings: { eyebrow: "Posture", title: "AI configuration findings" },
    vulnerabilities: { eyebrow: "Exposure", title: "AI vulnerabilities" },
    issues: { eyebrow: "Correlation", title: "AI issues & paths" },
    codeToCloud: { eyebrow: "Lineage", title: "Code to cloud" },
    runtime: { eyebrow: "Runtime", title: "AI runtime activity" },
    detections: { eyebrow: "Behavior", title: "Runtime detections" },
    investigations: { eyebrow: "Response", title: "Investigation casework" },
    sources: { eyebrow: "Data confidence", title: "Sources & coverage" },
    profile: { eyebrow: "Workspace", title: "Profile & organization" },
  };
  const content = titles[page];
  return (
    <header className="topbar">
      <button className="mobile-menu" onClick={onMenu} aria-label="Open menu"><Menu /></button>
      <div><span>{content.eyebrow}</span><h1>{content.title}</h1></div>
      <div className="topbar-actions">
        <button
          className="icon-button theme-toggle"
          title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
          aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
          aria-pressed={theme === "dark"}
          onClick={onToggleTheme}
        >
          {theme === "dark" ? <Sun size={17} /> : <Moon size={17} />}
        </button>
        <button className="icon-button" title="Refresh data" onClick={() => void onRefresh()}><RefreshCw size={17} /></button>
        <div className="environment"><span /> Evidence current</div>
        <div className="edition-badge">Community</div>
        {accountControls && <div className="account-controls">{accountControls}</div>}
      </div>
    </header>
  );
}

function ProfileUnavailable() {
  return (
    <div className="state-page">
      <UserRound />
      <h2>Hosted profile unavailable</h2>
      <p>Profile and organization management is available when Denali runs with Clerk.</p>
    </div>
  );
}

function Dashboard({
  summary,
  assets,
  coverage,
  issues,
  findingSummary,
  detectionSummary,
  vulnerabilitySummary,
  activitySummary,
  activities,
  deployments,
  onOpenAsset,
  onOpenIssue,
  onViewInventory,
  onViewSources,
  onNavigate,
}: {
  summary: Summary;
  assets: Asset[];
  coverage: Coverage[];
  issues: Issue[];
  findingSummary: FindingSummary;
  detectionSummary: RuntimeDetectionSummary;
  vulnerabilitySummary: VulnerabilitySummary;
  activitySummary: RuntimeActivitySummary;
  activities: RuntimeActivity[];
  deployments: CodeToCloudDeployment[];
  onOpenAsset: (id: string) => void;
  onOpenIssue: (id: string) => void;
  onViewInventory: (kind?: string) => void;
  onViewSources: () => void;
  onNavigate: (page: Page) => void;
}) {
  const unreviewedWorkloads = assets.filter(
    (asset) => asset.kind === "ai_workload" && asset.governance_status === "unreviewed",
  ).length;
  const provenDeployments = deployments.length;
  const complete = coverage.filter((item) => item.state === "complete").length;
  const allComplete = coverage.length > 0 && complete === coverage.length;
  const incompleteCoverage = coverage.length - complete;
  const aiResourceTotal = inventoryCategoryCount(summary.by_kind, "ai");
  const aiKinds = new Set(inventoryKinds(summary.by_kind, "ai"));
  const kinds = Object.entries(summary.by_kind)
    .filter(([kind]) => aiKinds.has(kind))
    .sort(([, left], [, right]) => right - left);
  const severityRank: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, informational: 1, unknown: 0 };
  const priorityIssue = [...issues]
    .filter((issue) => issue.state === "open")
    .sort((left, right) => (severityRank[right.severity] ?? 0) - (severityRank[left.severity] ?? 0) || right.confidence - left.confidence)[0];
  const openFindings = findingSummary.by_state.open ?? 0;
  const openDetections = detectionSummary.by_state.open ?? 0;
  const findingSeverityDetail = ["critical", "high", "medium"]
    .map((severity) => [severity, findingSummary.open_by_severity[severity] ?? 0] as const)
    .filter(([, count]) => count > 0)
    .map(([severity, count]) => `${count} ${severity}`)
    .join(" · ");
  const detectionSeverityDetail = ["critical", "high", "medium"]
    .map((severity) => [severity, detectionSummary.open_by_severity[severity] ?? 0] as const)
    .filter(([, count]) => count > 0)
    .map(([severity, count]) => `${count} ${severity}`)
    .join(" · ");
  const criticalVulnerabilityOccurrences = vulnerabilitySummary.open_by_severity.critical ?? 0;
  const fixableVulnerabilityOccurrences = vulnerabilitySummary.open_by_fix_state.fixed ?? 0;
  const vulnerabilityAssessed = coverage.some(
    (item) => item.plane === "vulnerabilities" && !item.connector_id.includes("demo"),
  );
  const activityAssessed = coverage.some(
    (item) => ["runtime_activity", "bedrock_management_activity", "vertex_cloud_audit_activity", "azure_ai_management_activity", "entra_ai_signins", "entra_ai_directory_audits"].includes(item.plane) && !item.connector_id.includes("demo"),
  );
  const timestamps = [
    ...assets.map((asset) => asset.last_seen_at),
    ...coverage.map((item) => item.collected_at),
    ...issues.map((issue) => issue.last_seen_at),
    ...activities.map((activity) => activity.occurred_at),
  ].filter(Boolean).sort();
  const freshest = timestamps.at(-1);

  return (
    <div className="page-stack dashboard-page">
      <section className="brief-intro">
        <div>
          <span className="eyebrow">EVIDENCE BRIEF</span>
          <h2>Your AI estate, explained.</h2>
          <p>A prioritized operating picture built only from retained inventory, posture, runtime, and correlation evidence.</p>
        </div>
      <div className="brief-freshness">
        <Clock3 size={16} />
        <span>Latest evidence</span>
        <strong>{freshest ? formatTime(freshest) : "Not collected"}</strong>
      </div>
      </section>

      {deployments.length > 0 && <VerifiedDeployments deployments={deployments} onOpen={() => onNavigate("codeToCloud")} />}

      <section className="command-grid">
        <section className="denali-brief">
          <div className="brief-header">
            <div><span className="brief-label"><Sparkles size={15} /> DENALI BRIEF</span><h3>What deserves attention now</h3></div>
            <span className="deterministic-badge"><ShieldCheck size={14} /> Evidence-backed</span>
          </div>
          <div className="brief-priorities">
            <button className="brief-priority" onClick={() => priorityIssue ? onOpenIssue(priorityIssue.id) : onNavigate(openDetections > 0 ? "detections" : "issues")}>
              <span className="priority-number">01</span>
              <span className="priority-copy">
                <small>{priorityIssue ? `${priorityIssue.severity.toUpperCase()} CORRELATED ISSUE` : openDetections > 0 ? "RUNTIME DETECTION" : "CORRELATION"}</small>
                <strong>{priorityIssue?.title ?? (openDetections > 0 ? `${openDetections} open runtime detection${openDetections === 1 ? "" : "s"}` : "No open correlated issue is currently retained")}</strong>
                <span>{priorityIssue ? `${Math.round(priorityIssue.confidence * 100)}% confidence · ${priorityIssue.finding_count + priorityIssue.detection_count + priorityIssue.activity_count} linked signals` : openDetections > 0 ? `${detectionSeverityDetail || "Evidence-linked behavior"} · review before correlation` : "No issue has crossed a configured correlation threshold."}</span>
              </span>
              <ChevronRight size={19} />
            </button>
            <button className="brief-priority" onClick={() => onNavigate("findings")}>
              <span className="priority-number">02</span>
              <span className="priority-copy">
                <small>CONFIGURATION POSTURE</small>
                <strong>{openFindings === 0 ? "No open configuration findings" : `${openFindings} open configuration finding${openFindings === 1 ? "" : "s"}`}</strong>
                <span>{openFindings > 0 ? `${findingSeverityDetail || "Evidence-backed findings"} · inspect affected resources` : "No retained finding currently requires review."}</span>
              </span>
              <ChevronRight size={19} />
            </button>
            <button className="brief-priority" onClick={() => onViewInventory("ai_workload")}>
              <span className="priority-number">03</span>
              <span className="priority-copy">
                <small>AI WORKLOAD GOVERNANCE</small>
                <strong>{unreviewedWorkloads === 0 ? "No observed AI workloads await review" : `${unreviewedWorkloads} observed AI workload${unreviewedWorkloads === 1 ? "" : "s"} await review`}</strong>
                <span>Observed in cloud control planes · governance decisions remain with your team</span>
              </span>
              <ChevronRight size={19} />
            </button>
            <button className="brief-priority" onClick={() => onNavigate("vulnerabilities")}>
              <span className="priority-number">04</span>
              <span className="priority-copy">
                <small>AI STACK EXPOSURE</small>
                <strong>{vulnerabilityAssessed ? `${vulnerabilitySummary.open_vulnerability_ids} distinct open vulnerabilities` : "Vulnerability exposure has not been assessed"}</strong>
                <span>{vulnerabilityAssessed ? `${criticalVulnerabilityOccurrences} critical occurrences · ${fixableVulnerabilityOccurrences} with a scanner-provided fix` : "Import a bounded SBOM and vulnerability scan before interpreting exposure."}</span>
              </span>
              <ChevronRight size={19} />
            </button>
          </div>
        </section>

        <aside className="panel evidence-rail">
          <div className="evidence-rail-header">
            <span className="eyebrow">EVIDENCE BOUNDARY</span>
            <h3>What the data can support</h3>
            <p>Verified observations stay separate from decisions Denali cannot make for you.</p>
          </div>
          <div className={`evidence-health ${allComplete ? "complete" : "attention"}`}>
            {allComplete ? <CircleCheck size={19} /> : <CircleAlert size={19} />}
            <span><strong>{complete}/{coverage.length} collection planes complete</strong><small>{allComplete ? "Declared coverage is current" : "Some declared coverage is incomplete"}</small></span>
          </div>
          <div className="evidence-boundary-list">
            <button className="evidence-boundary-item proven" onClick={() => onNavigate("codeToCloud")}>
              <span>PROVEN</span>
              <strong>{provenDeployments} proven deployment link{provenDeployments === 1 ? "" : "s"}</strong>
              <small>Exact source declaration + independently observed cloud identity</small>
              <ChevronRight size={16} />
            </button>
            <button className="evidence-boundary-item undecided" onClick={() => onViewInventory("ai_workload")}>
              <span>NEEDS DECISION</span>
              <strong>{unreviewedWorkloads} AI workload review{unreviewedWorkloads === 1 ? "" : "s"}</strong>
              <small>{incompleteCoverage === 0 ? "No declared collection gap" : `${incompleteCoverage} incomplete collection plane${incompleteCoverage === 1 ? "" : "s"}`}</small>
              <ChevronRight size={16} />
            </button>
          </div>
          <div className="evidence-rail-actions">
            <button onClick={onViewSources}>Inspect evidence sources <ChevronRight size={15} /></button>
            <button onClick={() => onViewInventory("ai_workload")}>Review workload governance <ChevronRight size={15} /></button>
          </div>
        </aside>
      </section>

      <section className="metric-grid">
        <MetricCard icon={Boxes} color="coral" label="AI resources" value={aiResourceTotal} detail={`${kinds.length} normalized AI resource types`} onClick={() => onViewInventory()} />
        <MetricCard icon={CircleHelp} color="amber" label="AI workloads to review" value={unreviewedWorkloads} detail="Governance state not yet decided" onClick={() => onViewInventory("ai_workload")} />
        <MetricCard icon={ShieldCheck} color="green" label="Proven deployments" value={provenDeployments} detail="Exact source + cloud identity" onClick={() => onNavigate("codeToCloud")} />
        <MetricCard icon={Activity} color="blue" label="Runtime observations" value={activityAssessed ? activitySummary.total : "N/A"} detail={activityAssessed ? `${activitySummary.last_24h} observed in the last 24 hours` : "No non-fixture activity coverage"} onClick={() => onNavigate("runtime")} />
      </section>

      <section className="dashboard-grid">
        <div className="panel inventory-map-panel">
          <PanelHeader eyebrow="VISIBILITY" title="Your AI system" action="Explore inventory" onAction={() => onViewInventory()} />
          <div className="composition-list">
            {kinds.map(([kind, count]) => {
              const itemMeta = meta(kind);
              const Icon = itemMeta.icon;
              return (
                <button key={kind} className="composition-row" onClick={() => onViewInventory(kind)}>
                  <span className={`asset-icon ${itemMeta.color}`}><Icon size={18} /></span>
                  <span className="composition-name"><strong>{itemMeta.plural}</strong><small>{count === 1 ? "1 discovered resource" : `${count} discovered resources`}</small></span>
                  <span className="composition-bar"><i style={{ width: `${Math.max(10, (count / Math.max(aiResourceTotal, 1)) * 100)}%` }} /></span>
                  <b>{count}</b><ChevronRight size={16} />
                </button>
              );
            })}
          </div>
        </div>

        <div className="right-stack">
          <div className="panel coverage-panel">
            <PanelHeader eyebrow="CONFIDENCE" title="Collection health" action="View sources" onAction={onViewSources} />
            <div className={`coverage-callout ${allComplete ? "complete" : "attention"}`}>
              {allComplete ? <CircleCheck /> : <CircleAlert />}
              <div><strong>{allComplete ? "Coverage is complete" : "Coverage needs attention"}</strong><span>{complete} of {coverage.length} declared collection planes completed</span></div>
            </div>
            {coverage.slice(0, 3).map((item) => <CoverageRow key={`${item.connector_id}-${item.plane}`} item={item} />)}
          </div>

          <div className="panel recent-panel">
            <PanelHeader eyebrow="RECENTLY SEEN" title="Inventory highlights" />
            {assets.slice(0, 4).map((asset) => <AssetMiniRow key={asset.id} asset={asset} onClick={() => onOpenAsset(asset.id)} />)}
          </div>
        </div>
      </section>
      <p className="fixture-note"><CircleHelp size={15} /> Counts describe retained evidence and declared collection planes. Absence of evidence is never presented as evidence of absence.</p>
    </div>
  );
}

function deploymentProvider(deployment: CodeToCloudDeployment) {
  const explicitProvider = String(deployment.workload_attributes.provider ?? deployment.attributes.provider ?? "").toLowerCase();
  const naturalKey = deployment.workload_natural_key.toLowerCase();
  if (explicitProvider.includes("azure") || naturalKey.includes("/subscriptions/") || naturalKey.includes("microsoft.")) return "Azure";
  if (explicitProvider.includes("aws") || naturalKey.startsWith("arn:aws:")) return "AWS";
  return "GCP";
}

function VerifiedDeployments({
  deployments,
  onOpen,
}: {
  deployments: CodeToCloudDeployment[];
  onOpen: () => void;
}) {
  const providerCount = new Set(
    deployments.map(deploymentProvider),
  ).size;
  const ordered = [...deployments].sort((left, right) => {
    const providerOrder = deploymentProvider(left).localeCompare(deploymentProvider(right));
    return providerOrder || left.workload_natural_key.localeCompare(right.workload_natural_key);
  });
  return (
    <section className="golden-path-panel">
      <div className="golden-path-head">
        <div>
          <span className="eyebrow"><Sparkles size={15} /> VERIFIED DEPLOYMENTS</span>
          <h3>{deployments.length} application{deployments.length === 1 ? "" : "s"} connected from source to runtime.</h3>
          <p>Trace each application from an immutable source revision to the exact workload independently observed in its cloud account.</p>
        </div>
        <button onClick={onOpen}>Explore deployment evidence <ChevronRight size={16} /></button>
      </div>
      <div className="golden-path-apps">
        {ordered.map((deployment, index) => {
          const provider = deploymentProvider(deployment);
          const repositorySlug = deployment.repository_natural_key.split("/").at(-1) ?? deployment.repository_name;
          const rawWorkloadName = deployment.workload_natural_key.split(/[/:]/).at(-1) ?? deployment.workload_name;
          const applicationName = deployment.workload_name !== rawWorkloadName
            ? deployment.workload_name
            : titleCase(repositorySlug.replaceAll("-", " "));
          const location = provider === "AWS"
            ? deployment.workload_natural_key.split(":")[3]
            : provider === "Azure"
              ? deployment.workload_natural_key.match(/\/locations\/([^/]+)/i)?.[1] ?? String(deployment.workload_attributes.location ?? "Azure")
              : deployment.workload_natural_key.match(/\/locations\/([^/]+)/)?.[1];
          return (
            <button className="golden-path-app" key={deployment.id} onClick={onOpen}>
              <span className={`golden-path-number ${provider.toLowerCase()}`}>{String(index + 1).padStart(2, "0")}</span>
              <span className="golden-path-copy">
                <small>{provider} · {location ?? "cloud runtime"}</small>
                <strong>{applicationName}</strong>
                <code>{deployment.repository_natural_key}</code>
              </span>
              <span className="golden-path-link"><GitBranch size={15} /><i /><ShieldCheck size={15} /></span>
              <span className="golden-path-runtime">
                <small>PROVEN RUNTIME</small>
                <strong>{deployment.workload_name}</strong>
                <em>{deployment.code_findings.length} source finding{deployment.code_findings.length === 1 ? "" : "s"} · {deployment.identity ? "identity observed" : "identity unavailable"}</em>
              </span>
              <ChevronRight size={18} />
            </button>
          );
        })}
      </div>
      <div className="golden-path-proof"><ShieldCheck size={18} /><span><strong>{deployments.length} verified source-to-runtime link{deployments.length === 1 ? "" : "s"}</strong> across {providerCount} cloud provider{providerCount === 1 ? "" : "s"}, retained from immutable source revisions and independent control-plane observations.</span></div>
    </section>
  );
}

function MetricCard({ icon: Icon, color, label, value, detail, onClick }: { icon: LucideIcon; color: string; label: string; value: string | number; detail: string; onClick?: () => void }) {
  return (
    <button className="metric-card" type="button" onClick={onClick} aria-label={`${label}: ${value}. ${detail}`}>
      <span className={`metric-icon ${color}`}><Icon /></span>
      <div><span>{label}</span><strong>{value}</strong><small>{detail}</small></div>
      <ChevronRight className="metric-chevron" size={18} aria-hidden="true" />
    </button>
  );
}

function PanelHeader({ eyebrow, title, action, onAction }: { eyebrow: string; title: string; action?: string; onAction?: () => void }) {
  return <div className="panel-header"><div><span>{eyebrow}</span><h3>{title}</h3></div>{action && <button onClick={onAction}>{action}<ChevronRight size={15} /></button>}</div>;
}

function CoverageRow({ item }: { item: Coverage }) {
  const detail = collectionDiagnostic(item.detail);
  return <div className="coverage-row"><span className={`status-dot ${item.state}`} /><div><strong>{titleCase(item.plane)}</strong><small>{item.connector_id} · {item.scope}</small>{detail && <p>{detail}</p>}</div><span className={`state-badge ${item.state}`}>{titleCase(item.state)}</span></div>;
}

function AssetMiniRow({ asset, onClick }: { asset: Asset; onClick: () => void }) {
  const itemMeta = meta(asset.kind); const Icon = itemMeta.icon;
  return <button className="asset-mini-row" onClick={onClick}><span className={`asset-icon ${itemMeta.color}`}><Icon size={17} /></span><span><strong>{asset.display_name ?? shortKey(asset.natural_key)}</strong><small>{itemMeta.label} · {asset.assertion_type?.replaceAll("_", " ")}</small></span><ChevronRight size={16} /></button>;
}

const INVENTORY_PAGE_SIZE = 50;

const INVENTORY_CATEGORY_COPY: Record<InventoryCategory, {
  label: string;
  countLabel: string;
  eyebrow: string;
  title: string;
  description: string;
  icon: LucideIcon;
}> = {
  ai: {
    label: "AI resources",
    countLabel: "AI resources",
    eyebrow: "CANONICAL AI INVENTORY",
    title: "Every AI resource, one trustworthy record.",
    description: "Applications, agents, models, tools, datastores, frameworks, workloads, and endpoints—normalized without dependency noise.",
    icon: BrainCircuit,
  },
  supporting: {
    label: "Supporting resources",
    countLabel: "supporting resources",
    eyebrow: "SUPPORTING CONTEXT",
    title: "The infrastructure around your AI estate.",
    description: "Repositories, cloud resources, and identities retained as evidence and deployment context.",
    icon: CloudCog,
  },
  components: {
    label: "Software composition",
    countLabel: "software components",
    eyebrow: "SOFTWARE COMPOSITION",
    title: "Dependencies, connected to the workloads that contain them.",
    description: "SBOM-derived packages remain available for vulnerability analysis without overwhelming AI inventory.",
    icon: Package,
  },
};

function Inventory({
  summary,
  navigation,
  onOpenAsset,
  refreshVersion,
}: {
  summary: Summary;
  navigation: FilterNavigation;
  onOpenAsset: (id: string) => void;
  refreshVersion: number;
}) {
  const search = navigation.values.q ?? "";
  const kind = navigation.values.kind ?? "all";
  const requestedCategory = inventoryCategory(navigation.values.category);
  const category = inventoryCategoryForKind(kind) ?? requestedCategory;
  const governanceValue = navigation.values.governance ?? "all";
  const governance = governanceValue === "approved" || governanceValue === "unreviewed" || governanceValue === "unwanted"
    ? governanceValue
    : "all";
  const requestedPage = Number.parseInt(navigation.values.page ?? "1", 10);
  const page = Number.isFinite(requestedPage) && requestedPage > 0 ? requestedPage : 1;
  const offset = (page - 1) * INVENTORY_PAGE_SIZE;
  const [result, setResult] = useState<AssetPage>({
    items: [], total: 0, limit: INVENTORY_PAGE_SIZE, offset: 0, category,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    void api.assets({
      category,
      kind: kind === "all" ? undefined : kind,
      governance: category === "components" ? "all" : governance,
      q: search,
      limit: INVENTORY_PAGE_SIZE,
      offset,
    }).then((response) => {
      if (!active) return;
      setResult(response);
      setLoading(false);
    }).catch((cause) => {
      if (!active) return;
      setError(cause instanceof Error ? cause.message : "Unable to load inventory");
      setLoading(false);
    });
    return () => { active = false; };
  }, [category, governance, kind, offset, refreshVersion, search]);

  useEffect(() => {
    if (!loading && result.total > 0 && offset >= result.total) {
      navigation.update({ page: null }, "replace");
    }
  }, [loading, navigation, offset, result.total]);

  const kinds = inventoryKinds(summary.by_kind, category);
  const copy = INVENTORY_CATEGORY_COPY[category];
  const categoryTotal = inventoryCategoryCount(summary.by_kind, category);
  const pageLoading = loading || result.category !== category;
  const first = result.total === 0 ? 0 : result.offset + 1;
  const last = Math.min(result.offset + result.items.length, result.total);
  const categoryTabs = (Object.keys(INVENTORY_CATEGORY_COPY) as InventoryCategory[]);

  return (
    <div className="page-stack">
      <section className="page-intro"><div><span className="eyebrow">{copy.eyebrow}</span><h2>{copy.title}</h2><p>{copy.description}</p></div><div className="result-count"><strong>{pageLoading && !search && kind === "all" && governance === "all" ? categoryTotal : result.total}</strong><span>{copy.countLabel}</span></div></section>
      <nav className="inventory-categories" aria-label="Inventory categories">
        {categoryTabs.map((item) => {
          const itemCopy = INVENTORY_CATEGORY_COPY[item];
          const Icon = itemCopy.icon;
          return <button
            type="button"
            key={item}
            className={item === category ? "is-active" : ""}
            onClick={() => navigation.update({
              category: item === "ai" ? null : item,
              kind: null,
              governance: null,
              page: null,
            })}
          >
            <Icon size={17} />
            <span>{itemCopy.label}</span>
            <strong>{inventoryCategoryCount(summary.by_kind, item)}</strong>
          </button>;
        })}
      </nav>
      <section className="panel inventory-panel">
        <div className="filterbar">
          <label className="search-field"><Search size={18} /><input maxLength={200} value={search} onChange={(event) => navigation.update({ q: event.target.value || null, page: null }, "replace")} placeholder={category === "components" ? "Search package, version, or workload…" : "Search name, key, or type…"} /></label>
          {category !== "components" && <label className="select-field"><ListFilter size={16} /><select value={kind} onChange={(event) => navigation.update({ kind: event.target.value === "all" ? null : event.target.value, page: null })}><option value="all">All resource types</option>{kinds.map((item) => <option key={item} value={item}>{meta(item).plural}</option>)}</select></label>}
          {category !== "components" && <label className="select-field"><Filter size={16} /><select value={governance} onChange={(event) => navigation.update({ governance: event.target.value === "all" ? null : event.target.value, page: null })}><option value="all">All governance</option><option value="approved">Approved</option><option value="unreviewed">Unreviewed</option><option value="unwanted">Unwanted</option></select></label>}
          {(search || kind !== "all" || (category !== "components" && governance !== "all")) && <button className="clear-button" onClick={() => navigation.update({ q: null, kind: null, governance: null, page: null })}>Clear filters</button>}
        </div>
        <div className={category === "components" ? "component-table" : "inventory-table"} role="table" aria-label={copy.label}>
          {category === "components"
            ? <div className="component-table-head" role="row"><span>Component</span><span>Ecosystem</span><span>Observed workload</span><span>Verification</span><span>Last seen</span><span /></div>
            : <div className="inventory-table-head" role="row"><span>Resource</span><span>Type</span><span>Verification</span><span>Governance</span><span>Last seen</span><span /></div>}
          {!pageLoading && !error && result.items.map((asset) => category === "components"
            ? <ComponentTableRow key={asset.id} asset={asset} onClick={() => onOpenAsset(asset.id)} />
            : <AssetTableRow key={asset.id} asset={asset} onClick={() => onOpenAsset(asset.id)} />)}
          {pageLoading && <div className="inventory-loading"><RefreshCw /><span>Loading {copy.label.toLowerCase()}…</span></div>}
          {error && <div className="empty-state"><CircleAlert /><strong>Inventory could not be loaded</strong><span>{error}</span></div>}
          {!pageLoading && !error && result.items.length === 0 && <div className="empty-state"><Search /><strong>No {copy.label.toLowerCase()} match these filters</strong><span>Try another name or clear the selected filters.</span></div>}
        </div>
        {!pageLoading && !error && result.total > 0 && <div className="inventory-pagination">
          <span>Showing {first}–{last} of {result.total}</span>
          <div>
            <button type="button" disabled={page === 1} onClick={() => navigation.update({ page: page > 2 ? String(page - 1) : null })}><ChevronLeft size={16} /> Previous</button>
            <strong>Page {page}</strong>
            <button type="button" disabled={last >= result.total} onClick={() => navigation.update({ page: String(page + 1) })}>Next <ChevronRight size={16} /></button>
          </div>
        </div>}
      </section>
    </div>
  );
}

function componentRecord(asset: Asset): Record<string, unknown> {
  const component = asset.attributes?.component;
  return component && typeof component === "object" && !Array.isArray(component)
    ? component as Record<string, unknown>
    : {};
}

function ComponentTableRow({ asset, onClick }: { asset: Asset; onClick: () => void }) {
  const component = componentRecord(asset);
  const ecosystem = typeof component.ecosystem === "string" ? component.ecosystem : "Unknown";
  const purl = typeof component.purl === "string" ? component.purl : asset.natural_key;
  const target = component.target && typeof component.target === "object" && !Array.isArray(component.target)
    ? component.target as Record<string, unknown>
    : {};
  const workload = typeof target.natural_key === "string" ? target.natural_key : "Workload unavailable";
  return <button className="component-table-row" role="row" onClick={onClick}>
    <span className="resource-cell"><span className="asset-icon amber"><Package size={18} /></span><span><strong>{asset.display_name ?? shortKey(asset.natural_key)}</strong><small>{purl}</small></span></span>
    <span>{titleCase(ecosystem)}</span>
    <span className="component-workload" title={workload}>{workload}</span>
    <span><span className="verification"><Check size={13} />{titleCase(asset.assertion_type ?? "unknown")}</span><small className="confidence">{Math.round((asset.confidence ?? 0) * 100)}% confidence</small></span>
    <span>{formatTime(asset.last_seen_at)}</span><span><ChevronRight size={17} /></span>
  </button>;
}

function AssetTableRow({ asset, onClick }: { asset: Asset; onClick: () => void }) {
  const itemMeta = meta(asset.kind); const Icon = itemMeta.icon;
  return <button className="inventory-table-row" role="row" onClick={onClick}>
    <span className="resource-cell"><span className={`asset-icon ${itemMeta.color}`}><Icon size={18} /></span><span><strong>{asset.display_name ?? shortKey(asset.natural_key)}</strong><small>{asset.natural_key}</small></span></span>
    <span>{itemMeta.label}</span>
    <span><span className="verification"><Check size={13} />{titleCase(asset.assertion_type ?? "unknown")}</span><small className="confidence">{Math.round((asset.confidence ?? 0) * 100)}% confidence</small></span>
    <span><span className={`governance-badge ${asset.governance_status}`}>{titleCase(asset.governance_status)}</span></span>
    <span>{formatTime(asset.last_seen_at)}</span><span><ChevronRight size={17} /></span>
  </button>;
}

const SEVERITY_ORDER: FindingSeverity[] = ["critical", "high", "medium", "low", "informational", "unknown"];

function Findings({
  summary,
  findings,
  navigation,
  onOpenFinding,
}: {
  summary: FindingSummary;
  findings: Finding[];
  navigation: FilterNavigation;
  onOpenFinding: (id: string) => void;
}) {
  const search = navigation.values.q ?? "";
  const severity = navigation.values.severity ?? "all";
  const state = navigation.values.state ?? "open";
  const filtered = useMemo(
    () =>
      findings.filter((finding) => {
        const haystack = `${finding.title} ${finding.rule_uid} ${finding.connector_id} ${finding.class_name}`.toLowerCase();
        return (
          haystack.includes(search.toLowerCase()) &&
          (severity === "all" || finding.severity === severity) &&
          (state === "all" || finding.state === state)
        );
      }),
    [findings, search, severity, state],
  );

  return <div className="page-stack findings-page">
    <section className="page-intro"><div><span className="eyebrow">ATOMIC, EVIDENCE-BEARING FACTS</span><h2>AI configuration findings</h2><p>Provider-neutral posture findings from Prowler, OCSF producers, and Denali-native checks—kept separate from inventory claims.</p></div><div className="result-count"><strong>{summary.by_state.open ?? 0}</strong><span>open findings</span></div></section>
    <section className="finding-metric-grid">
      {SEVERITY_ORDER.slice(0, 4).map((item) => <FindingMetric key={item} severity={item} count={summary.open_by_severity[item] ?? 0} />)}
    </section>
    <section className="panel findings-panel">
      <div className="filterbar">
        <label className="search-field"><Search size={18} /><input value={search} onChange={(event) => navigation.set("q", event.target.value, "", "replace")} placeholder="Search finding, rule, class, or source…" /></label>
        <label className="select-field"><CircleAlert size={16} /><select value={severity} onChange={(event) => navigation.set("severity", event.target.value, "all")}><option value="all">All severities</option>{SEVERITY_ORDER.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}</select></label>
        <label className="select-field"><ListFilter size={16} /><select value={state} onChange={(event) => navigation.set("state", event.target.value, "open")}><option value="all">All states</option><option value="open">Open</option><option value="unknown">Unknown</option><option value="suppressed">Suppressed</option><option value="resolved">Resolved</option></select></label>
        {(search || severity !== "all" || state !== "open") && <button className="clear-button" onClick={() => navigation.clear(["q", "severity", "state"])}>Reset</button>}
      </div>
      <div className="findings-table" role="table" aria-label="AI configuration findings">
        <div className="findings-table-head" role="row"><span>Finding</span><span>Severity</span><span>State</span><span>Affected</span><span>Source</span><span>Last seen</span><span /></div>
        {filtered.map((finding) => <FindingTableRow key={finding.id} finding={finding} onClick={() => onOpenFinding(finding.id)} />)}
        {filtered.length === 0 && <div className="empty-state"><ShieldCheck /><strong>{findings.length === 0 ? "No findings have been imported" : "No findings match these filters"}</strong><span>{findings.length === 0 ? "Connect a supported posture scanner or import a bounded Prowler JSON-OCSF report." : "Reset the filters or include resolved findings."}</span></div>}
      </div>
    </section>
    <p className="fixture-note"><CircleHelp size={15} /> Findings are evaluated conditions. Resource references do not create inventory assets or graph edges.</p>
  </div>;
}

function FindingMetric({ severity, count }: { severity: FindingSeverity; count: number | string }) {
  return <div className={`finding-metric severity-${severity}`}><span className="severity-mark"><CircleAlert /></span><div><span>{titleCase(severity)}</span><strong>{count}</strong><small>{typeof count === "number" ? `open ${count === 1 ? "finding" : "findings"}` : "not evaluated"}</small></div></div>;
}

function FindingTableRow({ finding, onClick }: { finding: Finding; onClick: () => void }) {
  return <button className="findings-table-row" role="row" onClick={onClick}>
    <span className="finding-title-cell"><span className={`finding-icon severity-${finding.severity}`}><CircleAlert size={18} /></span><span><strong>{finding.title}</strong><small>{finding.rule_uid} · {finding.class_name}</small></span></span>
    <span><span className={`severity-badge ${finding.severity}`}>{titleCase(finding.severity)}</span></span>
    <span><span className={`finding-state ${finding.state}`}>{titleCase(finding.state)}</span></span>
    <span>{finding.resource_count} {finding.resource_count === 1 ? "resource" : "resources"}</span>
    <span className="finding-source"><strong>{finding.connector_id}</strong><small>{finding.connection_id}</small></span>
    <span>{formatTime(finding.last_seen_at)}</span><span><ChevronRight size={17} /></span>
  </button>;
}

function FindingDrawer({ findingId, tab, onTab, onClose }: { findingId: string; tab: FindingDetailTab; onTab: (tab: string) => void; onClose: () => void }) {
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setDetail(null); setError(null);
    api.finding(findingId).then(setDetail).catch((cause) => setError(cause instanceof Error ? cause.message : "Unable to load finding"));
  }, [findingId]);

  return <div className="drawer-layer"><button className="drawer-scrim" onClick={onClose} aria-label="Close finding detail" /><aside className="resource-drawer finding-drawer" aria-label="Finding detail">
    {!detail && !error ? <LoadingState compact /> : error ? <ErrorState message={error} subject="finding" /> : detail && <>
      <div className="drawer-header finding-drawer-header"><button className="drawer-close" onClick={onClose}><X /></button><span className={`finding-icon large severity-${detail.severity}`}><CircleAlert /></span><div><span>{detail.class_name}</span><h2>{detail.title}</h2><p>{detail.rule_uid} · {detail.connector_id}</p></div><span className={`severity-badge ${detail.severity}`}>{titleCase(detail.severity)}</span></div>
      <div className="finding-summary-strip"><span className={`finding-state ${detail.state}`}>{titleCase(detail.state)}</span><span><strong>{detail.resources.length}</strong> affected {detail.resources.length === 1 ? "resource" : "resources"}</span><span><strong>{Object.keys(detail.compliance).length}</strong> frameworks</span><span>Last seen <strong>{formatTime(detail.last_seen_at)}</strong></span></div>
      <div className="drawer-tabs">{(["overview", "evidence", "history"] as const).map((item) => <button key={item} className={tab === item ? "active" : ""} onClick={() => onTab(item)}>{titleCase(item)}{item === "history" && <small>{detail.observations.length}</small>}</button>)}</div>
      <div className="drawer-content">
        {tab === "overview" ? <FindingOverview detail={detail} /> : tab === "evidence" ? <FindingEvidence detail={detail} /> : <FindingHistory detail={detail} />}
      </div>
    </>}
  </aside></div>;
}

function FindingOverview({ detail }: { detail: FindingDetail }) {
  return <div className="detail-stack">
    <div className="finding-narrative"><span>WHAT DENALI OBSERVED</span><p>{detail.description ?? "The source did not provide a description."}</p></div>
    {detail.risk && <DetailSection title="Risk and impact"><p className="finding-copy">{detail.risk}</p></DetailSection>}
    {detail.remediation && <DetailSection title="Recommended remediation"><p className="finding-copy">{detail.remediation}</p>{detail.remediation_references.length > 0 && <div className="reference-list">{detail.remediation_references.map((reference) => <a key={reference} href={reference} target="_blank" rel="noreferrer"><Link2 />{reference}</a>)}</div>}</DetailSection>}
    <DetailSection title="Finding properties"><div className="property-grid"><Property label="Rule" value={detail.rule_uid} mono /><Property label="Evaluation" value={titleCase(detail.evaluation_result)} /><Property label="First seen" value={formatTime(detail.first_seen_at)} /><Property label="Last changed" value={formatTime(detail.last_changed_at)} /><Property label="Source" value={detail.connector_id} /><Property label="Connection" value={detail.connection_id} /><Property label="OCSF class" value={`${detail.class_name} (${detail.class_uid})`} /><Property label="Scope" value={detail.scope_key} mono /></div></DetailSection>
    <DetailSection title="Affected resources"><div className="affected-list">{detail.resources.map((resource) => <div key={resource.uid}><span className="affected-icon"><Boxes /></span><span><strong>{resource.name ?? shortKey(resource.uid)}</strong><small>{resource.resource_type ?? "Resource"} · {resource.provider ?? "Unknown provider"}</small><code>{resource.uid}</code></span>{resource.region && <em>{resource.region}</em>}</div>)}</div></DetailSection>
    {Object.keys(detail.compliance).length > 0 && <DetailSection title="Related frameworks"><div className="compliance-list">{Object.entries(detail.compliance).map(([framework, controls]) => <div key={framework}><strong>{framework}</strong><span>{controls.map((control) => <i key={control}>{control}</i>)}</span></div>)}</div></DetailSection>}
  </div>;
}

function FindingEvidence({ detail }: { detail: FindingDetail }) {
  return <div className="detail-stack"><div className="evidence-principle"><ShieldCheck /><div><strong>Source evidence remains intact</strong><p>Denali normalizes the security fact without copying arbitrary OCSF resource data or turning references into inventory.</p></div></div><DetailSection title="Evidence"><div className="evidence-card"><Property label="Source type" value={detail.evidence.source_type} /><Property label="Observed at" value={formatTime(detail.evidence.observed_at)} /><Property label="Locator" value={detail.evidence.locator} mono /><Property label="Source UID" value={detail.source_uid} mono /><details><summary>Normalized evidence payload</summary><pre>{JSON.stringify(detail.evidence.payload, null, 2)}</pre></details></div></DetailSection>{Object.keys(detail.attributes).length > 0 && <DetailSection title="Source metadata"><div className="attribute-list">{Object.entries(detail.attributes).map(([key, value]) => <div key={key}><span>{titleCase(key)}</span><strong>{String(value)}</strong></div>)}</div></DetailSection>}</div>;
}

function FindingHistory({ detail }: { detail: FindingDetail }) {
  const groups = useMemo(() => detail.observations.reduce<Array<{
    latest: FindingDetail["observations"][number];
    earliest: FindingDetail["observations"][number];
    count: number;
    key: string;
  }>>((result, observation) => {
    const semanticKey = [observation.evaluation_result, observation.severity, observation.state, observation.scope_key].join("|");
    const previous = result.at(-1);
    if (previous?.key === semanticKey) {
      previous.earliest = observation;
      previous.count += 1;
    } else {
      result.push({ latest: observation, earliest: observation, count: 1, key: semanticKey });
    }
    return result;
  }, []), [detail.observations]);

  return <div className="detail-stack"><div className="history-intro"><Clock3 /><div><strong>Observation history</strong><p>Repeated collections are grouped unless the finding's security meaning changes.</p></div></div><div className="finding-history">{groups.map((group) => <div key={`${group.key}-${group.latest.collected_at}`}><span className={`history-dot ${group.latest.state}`} /><div><strong>{titleCase(group.latest.evaluation_result)} · {titleCase(group.latest.severity)}</strong><small>{formatTime(group.latest.collected_at)}{group.count > 1 ? ` · observed ${group.count} times since ${formatTime(group.earliest.collected_at)}` : ""}</small><p>{titleCase(group.latest.state)} in {group.latest.scope_key}</p></div></div>)}</div></div>;
}

function Vulnerabilities({
  summary,
  vulnerabilities,
  coverage,
  assets,
  canWrite,
  navigation,
  onOpenVulnerability,
  onChanged,
}: {
  summary: VulnerabilitySummary;
  vulnerabilities: Vulnerability[];
  coverage: Coverage[];
  assets: Asset[];
  canWrite: boolean;
  navigation: FilterNavigation;
  onOpenVulnerability: (id: string) => void;
  onChanged: () => Promise<void>;
}) {
  const search = navigation.values.q ?? "";
  const severity = navigation.values.severity ?? "all";
  const state = navigation.values.state ?? "open";
  const fix = navigation.values.fix ?? "all";
  const filtered = useMemo(() => vulnerabilities.filter((item) => {
    const component = item.component_name ?? item.component_natural_key;
    const haystack = `${item.vulnerability_id} ${item.title ?? ""} ${component} ${item.scanner}`.toLowerCase();
    return haystack.includes(search.toLowerCase()) &&
      (severity === "all" || item.severity === severity) &&
      (state === "all" || item.state === state) &&
      (fix === "all" || item.fix_state === fix);
  }), [fix, search, severity, state, vulnerabilities]);
  const fixable = summary.open_by_fix_state.fixed ?? 0;
  const exploited = (summary.open_by_exploit_state.known_exploited ?? 0) +
    (summary.open_by_exploit_state.public_exploit ?? 0);
  const assessed = coverage.some(
    (item) => item.plane === "vulnerabilities" && !item.connector_id.includes("demo"),
  );
  const metricValue = (value: number) => assessed ? value : "N/A";
  const metricDetail = assessed ? "affected occurrences" : "not assessed";
  const workloads = assets.filter((asset) => asset.kind === "ai_workload");

  return <div className="page-stack vulnerabilities-page">
    <section className="page-intro"><div><span className="eyebrow">SBOM-FIRST EXPOSURE</span><h2>Vulnerabilities in the AI stack</h2><p>Scanner-neutral vulnerabilities mapped to exact component occurrences and the AI workloads that contain them.</p></div><div className="result-count"><strong>{assessed ? summary.open_vulnerability_ids : "N/A"}</strong><span>{assessed ? "distinct open vulnerabilities" : "vulnerability coverage"}</span><small>{assessed ? `${summary.by_state.open ?? 0} affected component occurrences` : "No non-fixture scan imported"}</small></div></section>
    <section className="vulnerability-metric-grid">
      <VulnerabilityMetric icon={CircleAlert} tone="critical" label="Critical" value={metricValue(summary.open_by_severity.critical ?? 0)} detail={metricDetail} />
      <VulnerabilityMetric icon={CircleAlert} tone="high" label="High" value={metricValue(summary.open_by_severity.high ?? 0)} detail={metricDetail} />
      <VulnerabilityMetric icon={ShieldCheck} tone="fixable" label="Fix available" value={metricValue(fixable)} detail={metricDetail} />
      <VulnerabilityMetric icon={Bug} tone="exploit" label="Exploit evidence" value={metricValue(exploited)} detail={metricDetail} />
    </section>
    {!assessed && <section className="vulnerability-automation-note"><ShieldCheck /><div><strong>Waiting for automatic deployment evidence</strong><p>Connected repository workflows can submit a Syft SBOM and Grype scan after deployment. Denali links the pair only when its immutable image digest exactly matches a workload independently observed in the cloud—no workload selection is required.</p></div></section>}
    {canWrite && workloads.length > 0 && (
      <VulnerabilityImportPanel workloads={workloads} onChanged={onChanged} />
    )}
    <section className="panel vulnerabilities-panel">
      <div className="filterbar">
        <label className="search-field"><Search size={18} /><input value={search} onChange={(event) => navigation.set("q", event.target.value, "", "replace")} placeholder="Search CVE, component, or scanner…" /></label>
        <label className="select-field"><CircleAlert size={16} /><select value={severity} onChange={(event) => navigation.set("severity", event.target.value, "all")}><option value="all">All severities</option>{SEVERITY_ORDER.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}</select></label>
        <label className="select-field"><ListFilter size={16} /><select value={state} onChange={(event) => navigation.set("state", event.target.value, "open")}><option value="all">All states</option><option value="open">Open</option><option value="unknown">Unknown</option><option value="suppressed">Suppressed</option><option value="resolved">Resolved</option></select></label>
        <label className="select-field"><ShieldCheck size={16} /><select value={fix} onChange={(event) => navigation.set("fix", event.target.value, "all")}><option value="all">Any fix state</option><option value="fixed">Fix available</option><option value="not_fixed">No fix</option><option value="wont_fix">Won't fix</option><option value="unknown">Unknown fix state</option></select></label>
        {(search || severity !== "all" || state !== "open" || fix !== "all") && <button className="clear-button" onClick={() => navigation.clear(["q", "severity", "state", "fix"])}>Reset</button>}
      </div>
      <div className="vulnerabilities-table" role="table" aria-label="AI vulnerabilities">
        <div className="vulnerabilities-table-head" role="row"><span>Vulnerability</span><span>Severity</span><span>Component</span><span>Fix</span><span>Scanner</span><span>Last seen</span><span /></div>
        {filtered.map((item) => <VulnerabilityTableRow key={item.id} item={item} onClick={() => onOpenVulnerability(item.id)} />)}
        {filtered.length === 0 && <div className="empty-state"><ShieldCheck /><strong>{vulnerabilities.length === 0 ? "No deployed image has been assessed yet" : "No vulnerabilities match these filters"}</strong><span>{vulnerabilities.length === 0 ? "Evidence will appear here after a connected deployment workflow scans an exact cloud-observed image." : "Reset the filters or include resolved vulnerabilities."}</span></div>}
      </div>
    </section>
    <p className="fixture-note"><ShieldCheck size={15} /> A package match is evidence, not certainty. Scanner match method, Denali-derived confidence, database version, and component correlation stay visible.</p>
  </div>;
}

function VulnerabilityImportPanel({
  workloads,
  onChanged,
}: {
  workloads: Asset[];
  onChanged: () => Promise<void>;
}) {
  const [targetAssetId, setTargetAssetId] = useState(workloads[0]?.id ?? "");
  const [syftReport, setSyftReport] = useState<Record<string, unknown> | null>(null);
  const [grypeReport, setGrypeReport] = useState<Record<string, unknown> | null>(null);
  const [syftName, setSyftName] = useState("");
  const [grypeName, setGrypeName] = useState("");
  const [authoritative, setAuthoritative] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function loadReport(
    file: File | undefined,
    expectedTool: "syft" | "grype",
    setReport: (value: Record<string, unknown> | null) => void,
    setName: (value: string) => void,
  ) {
    setError(null);
    setMessage(null);
    if (!file) {
      setReport(null);
      setName("");
      return;
    }
    if (file.size > 16 * 1024 * 1024) {
      setError(`${expectedTool === "syft" ? "Syft" : "Grype"} report exceeds 16 MB.`);
      setReport(null);
      setName("");
      return;
    }
    try {
      const parsed = JSON.parse(await file.text()) as Record<string, unknown>;
      const descriptor = parsed.descriptor as Record<string, unknown> | undefined;
      if (String(descriptor?.name ?? "").toLowerCase() !== expectedTool) {
        throw new Error(`This file does not identify itself as a ${expectedTool} report.`);
      }
      setReport(parsed);
      setName(file.name);
    } catch (cause) {
      setReport(null);
      setName("");
      setError(cause instanceof Error ? cause.message : "Report is not valid JSON.");
    }
  }

  async function submitImport() {
    if (!targetAssetId || !syftReport || !grypeReport) return;
    setSubmitting(true);
    setError(null);
    setMessage("Staging scanner evidence…");
    try {
      const accepted = await api.createVulnerabilityImport({
        target_asset_id: targetAssetId,
        syft_report: syftReport,
        grype_report: grypeReport,
        authoritative,
      });
      setMessage("Import queued. Denali is normalizing the reports…");
      const completed = await waitForAcceptedOperation<VulnerabilityImportJob>({
        fetchCurrent: () => api.vulnerabilityImport(accepted.id),
        isRunning: (job) => job.state === "queued" || job.state === "running",
        isComplete: (job) => job.state === "succeeded",
        stoppedMessage: "The import stopped before evidence could be normalized.",
        timeoutMessage: "The import is still running. Refresh to see the durable result.",
      });
      await onChanged();
      setMessage(
        `Imported ${completed.result?.component_count ?? 0} component assertions and ` +
        `${completed.result?.vulnerability_count ?? 0} distinct vulnerabilities.`,
      );
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Evidence import failed.");
      setMessage(null);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <details className="panel vulnerability-import-panel">
      <summary><span><strong>Advanced: import scanner evidence manually</strong><small>Use this recovery path only when a deployment workflow cannot submit its scan.</small></span><ChevronRight /></summary>
      <div className="vulnerability-import-copy">
        <span className="eyebrow">MANUAL RECOVERY</span>
        <h3>Attach an existing scanner pair</h3>
        <p>Upload native Syft and Grype JSON generated for the same exact deployed artifact. Denali verifies that both reports identify the same container image before attaching their evidence.</p>
      </div>
      <div className="vulnerability-import-fields">
        <label><span>Observed workload</span><select value={targetAssetId} onChange={(event) => setTargetAssetId(event.target.value)}>{workloads.map((workload) => <option key={workload.id} value={workload.id}>{workload.display_name ?? workload.natural_key}</option>)}</select></label>
        <label className="scan-file"><span>Syft JSON</span><input type="file" accept="application/json,.json" disabled={submitting} onChange={(event) => void loadReport(event.target.files?.[0], "syft", setSyftReport, setSyftName)} /><small>{syftName || "Choose the SBOM generated by Syft."}</small></label>
        <label className="scan-file"><span>Grype JSON</span><input type="file" accept="application/json,.json" disabled={submitting} onChange={(event) => void loadReport(event.target.files?.[0], "grype", setGrypeReport, setGrypeName)} /><small>{grypeName || "Choose the matching Grype vulnerability report."}</small></label>
      </div>
      <div className="vulnerability-import-actions">
        <label className="authoritative-toggle"><input type="checkbox" checked={authoritative} onChange={(event) => setAuthoritative(event.target.checked)} /><span><strong>Authoritative complete scan</strong><small>Allows a complete Grype report to resolve this scanner source’s missing prior observations.</small></span></label>
        <button className="primary-action" disabled={submitting || !targetAssetId || !syftReport || !grypeReport} onClick={() => void submitImport()}>{submitting ? "Importing…" : "Import evidence"}</button>
      </div>
      {message && <div className="vulnerability-import-status complete"><CircleCheck />{message}</div>}
      {error && <div className="vulnerability-import-status error"><CircleAlert />{error}</div>}
    </details>
  );
}

function VulnerabilityMetric({ icon: Icon, tone, label, value, detail }: { icon: LucideIcon; tone: string; label: string; value: number | string; detail: string }) {
  return <div className={`vulnerability-metric ${tone}`}><span><Icon /></span><div><small>{label}</small><strong>{value}</strong><em>{detail}</em></div></div>;
}

function VulnerabilityTableRow({ item, onClick }: { item: Vulnerability; onClick: () => void }) {
  const component = item.component_attributes?.component as Record<string, unknown> | undefined;
  const componentName = item.component_name ?? "Uncorrelated component";
  const version = typeof component?.version === "string" ? component.version : null;
  return <button className="vulnerabilities-table-row" role="row" onClick={onClick}>
    <span className="vulnerability-title-cell"><span className={`finding-icon severity-${item.severity}`}><Bug size={18} /></span><span><strong>{item.vulnerability_id}</strong><small>{item.exploit_state === "unknown" ? "Exploit status unknown" : titleCase(item.exploit_state)} · {item.source_count} {item.source_count === 1 ? "source" : "sources"}</small></span></span>
    <span><span className={`severity-badge ${item.severity}`}>{titleCase(item.severity)}</span></span>
    <span className="component-cell"><strong>{componentName}</strong><small>{version ? `Version ${version}` : item.component_correlated ? "Version retained in inventory" : "Inventory not yet correlated"}</small></span>
    <span><span className={`fix-badge ${item.fix_state}`}>{item.fix_state === "fixed" ? "Available" : titleCase(item.fix_state)}</span></span>
    <span className="finding-source"><strong>{item.scanner}</strong><small>{titleCase(item.match_method)} · {Math.round(item.match_confidence * 100)}%</small></span>
    <span>{formatTime(item.last_seen_at)}</span><span><ChevronRight size={17} /></span>
  </button>;
}

function VulnerabilityDrawer({ vulnerabilityId, tab, onTab, onClose, onOpenAsset }: { vulnerabilityId: string; tab: VulnerabilityDetailTab; onTab: (tab: string) => void; onClose: () => void; onOpenAsset: (id: string) => void }) {
  const [detail, setDetail] = useState<VulnerabilityDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setDetail(null); setError(null);
    api.vulnerability(vulnerabilityId).then(setDetail).catch((cause) => setError(cause instanceof Error ? cause.message : "Unable to load vulnerability"));
  }, [vulnerabilityId]);

  const winner = detail?.observations[0];
  return <div className="drawer-layer"><button className="drawer-scrim" onClick={onClose} aria-label="Close vulnerability detail" /><aside className="resource-drawer vulnerability-drawer" aria-label="Vulnerability detail">
    {!detail && !error ? <LoadingState compact /> : error ? <ErrorState message={error} subject="vulnerability" /> : detail && winner && <>
      <div className="drawer-header vulnerability-drawer-header"><button className="drawer-close" onClick={onClose}><X /></button><span className={`finding-icon large severity-${winner.severity}`}><Bug /></span><div><span>SOFTWARE VULNERABILITY</span><h2>{detail.vulnerability_id}</h2><p>{detail.component.display_name ?? detail.component.natural_key}</p></div><span className={`severity-badge ${winner.severity}`}>{titleCase(winner.severity)}</span></div>
      <div className="finding-summary-strip"><span className={`finding-state ${detail.state}`}>{titleCase(detail.state)}</span><span>CVSS <strong>{winner.cvss_score?.toFixed(1) ?? "Unknown"}</strong></span><span><strong>{detail.observations.filter((item) => !item.withdrawn_at).length}</strong> active sources</span><span>Last seen <strong>{formatTime(detail.last_seen_at)}</strong></span></div>
      <div className="drawer-tabs">{(["overview", "evidence", "sources"] as const).map((item) => <button key={item} className={tab === item ? "active" : ""} onClick={() => onTab(item)}>{titleCase(item)}{item === "sources" && <small>{detail.observations.length}</small>}</button>)}</div>
      <div className="drawer-content">{tab === "overview" ? <VulnerabilityOverview detail={detail} winner={winner} onOpenAsset={onOpenAsset} /> : tab === "evidence" ? <VulnerabilityEvidence detail={detail} winner={winner} /> : <VulnerabilitySources detail={detail} />}</div>
    </>}
  </aside></div>;
}

function VulnerabilityOverview({ detail, winner, onOpenAsset }: { detail: VulnerabilityDetail; winner: VulnerabilityDetail["observations"][number]; onOpenAsset: (id: string) => void }) {
  const component = detail.component.attributes?.component as Record<string, unknown> | undefined;
  return <div className="detail-stack">
    <div className="vulnerability-narrative"><span>WHAT THE SCANNER MATCHED</span><p>{winner.description ?? "The scanner did not provide a vulnerability description."}</p></div>
    <DetailSection title="Affected component"><button className={`vulnerability-resource ${detail.component.asset_id ? "linked" : ""}`} disabled={!detail.component.asset_id} onClick={() => detail.component.asset_id && onOpenAsset(detail.component.asset_id)}><span className="asset-icon amber"><Package /></span><span><strong>{detail.component.display_name ?? "Uncorrelated software component"}</strong><small>{String(component?.purl ?? detail.component.natural_key)}</small></span><span className={`correlation-badge ${detail.component.asset_id ? "complete" : "unknown"}`}>{detail.component.asset_id ? "Inventory correlated" : "Reference only"}</span>{detail.component.asset_id && <ChevronRight />}</button><button className={`vulnerability-resource ${detail.target.asset_id ? "linked" : ""}`} disabled={!detail.target.asset_id} onClick={() => detail.target.asset_id && onOpenAsset(detail.target.asset_id)}><span className="asset-icon coral"><Activity /></span><span><strong>{detail.target.display_name ?? "Uncorrelated scan target"}</strong><small>{detail.target.natural_key}</small></span><span className={`correlation-badge ${detail.target.asset_id ? "complete" : "unknown"}`}>{detail.target.asset_id ? "Inventory correlated" : "Reference only"}</span>{detail.target.asset_id && <ChevronRight />}</button></DetailSection>
    <DetailSection title="Fix guidance"><div className={`fix-callout ${winner.fix_state}`}><ShieldCheck /><div><strong>{winner.fix_state === "fixed" ? "A fixed version is available" : `Fix state: ${titleCase(winner.fix_state)}`}</strong><p>{winner.fixed_versions.length ? `Upgrade to ${winner.fixed_versions.join(", ")}. Denali reports scanner guidance; it has not applied this change.` : "The scanner did not provide a fixed version."}</p></div></div></DetailSection>
    <DetailSection title="Vulnerability properties"><div className="property-grid"><Property label="Vulnerability ID" value={detail.vulnerability_id} mono /><Property label="Severity" value={titleCase(winner.severity)} /><Property label="CVSS score" value={winner.cvss_score?.toFixed(1) ?? "Unknown"} /><Property label="Exploit evidence" value={titleCase(winner.exploit_state)} /><Property label="Match method" value={titleCase(winner.match_method)} /><Property label="Match confidence" value={`${Math.round(winner.match_confidence * 100)}% (Denali derived)`} /><Property label="Scanner" value={winner.connector_id} /><Property label="Database schema" value={winner.database_version ?? "Unknown"} /></div></DetailSection>
    {winner.aliases.length > 0 && <DetailSection title="Aliases"><div className="alias-list">{winner.aliases.map((alias) => <code key={alias}>{alias}</code>)}</div></DetailSection>}
  </div>;
}

function VulnerabilityEvidence({ detail, winner }: { detail: VulnerabilityDetail; winner: VulnerabilityDetail["observations"][number] }) {
  return <div className="detail-stack"><div className="evidence-principle"><ShieldCheck /><div><strong>Scanner evidence with explicit limits</strong><p>Denali preserves the exact report locator and bounded match facts. Match confidence is derived from scanner match type; exploit status is never inferred from advisory links.</p></div></div><DetailSection title="Winning observation"><div className="evidence-card"><Property label="Source type" value={winner.evidence.source_type} /><Property label="Observed at" value={formatTime(winner.evidence.observed_at)} /><Property label="Evidence locator" value={winner.evidence.locator} mono /><Property label="Source UID" value={winner.source_uid} mono /><Property label="Match method" value={titleCase(winner.match_method)} /><Property label="Confidence" value={`${Math.round(winner.match_confidence * 100)}%`} />{winner.cvss_vector && <Property label="CVSS vector" value={winner.cvss_vector} mono />}<details><summary>Normalized evidence payload</summary><pre>{JSON.stringify(winner.evidence.payload, null, 2)}</pre></details></div></DetailSection><DetailSection title="Scanner metadata"><div className="evidence-card"><Property label="Connector" value={winner.connector_id} /><Property label="Connection" value={winner.connection_id} /><Property label="Scope" value={winner.scope_key} mono /><Property label="Database built" value={winner.database_built_at ? formatTime(winner.database_built_at) : "Unknown"} /><details><summary>Bounded source attributes</summary><pre>{JSON.stringify(winner.attributes, null, 2)}</pre></details></div></DetailSection></div>;
}

function VulnerabilitySources({ detail }: { detail: VulnerabilityDetail }) {
  return <div className="detail-stack"><div className="history-intro"><Waypoints /><div><strong>Independent scanner observations</strong><p>One canonical vulnerability can retain multiple sources. A source resolves only its own observation.</p></div></div><div className="vulnerability-sources">{detail.observations.map((item) => <div key={`${item.connector_id}-${item.connection_id}-${item.source_uid}`} className={item.withdrawn_at ? "withdrawn" : "active"}><span className={`history-dot ${item.state}`} /><div><strong>{item.connector_id}</strong><small>{item.connection_id} · {titleCase(item.match_method)} · {Math.round(item.match_confidence * 100)}%</small><p>{item.withdrawn_at ? `Withdrawn ${formatTime(item.withdrawn_at)}` : `Observed ${formatTime(item.source_observed_at)}`} · database {item.database_version ?? "unknown"}</p></div><span className={`finding-state ${item.withdrawn_at ? "resolved" : item.state}`}>{item.withdrawn_at ? "Withdrawn" : titleCase(item.state)}</span></div>)}</div></div>;
}

function isTemporalIssue(issue: Issue) {
  return issue.attributes.correlation === "deterministic_temporal" || issue.detection_count > 0;
}

function aggregateIssueEvaluations(evaluations: IssueEvaluation[]) {
  if (evaluations.length === 0) return null;
  const states = evaluations.map((item) => item.state);
  const state: IssueEvaluation["state"] = states.every((item) => item === "complete")
    ? "complete"
    : states.every((item) => item === "not_supported")
      ? "not_supported"
      : states.some((item) => item === "failed" || item === "partial")
        ? "partial"
        : "unknown";
  const latest = [...evaluations].sort((left, right) => right.evaluated_at.localeCompare(left.evaluated_at))[0];
  return {
    state,
    evaluated_at: latest.evaluated_at,
    detail: evaluations.map((item) => item.detail).filter(Boolean).join(" ") || null,
  };
}

function Issues({
  summary,
  issues,
  evaluations,
  navigation,
  onOpenIssue,
}: {
  summary: IssueSummary;
  issues: Issue[];
  evaluations: IssueEvaluation[];
  navigation: FilterNavigation;
  onOpenIssue: (id: string) => void;
}) {
  const search = navigation.values.q ?? "";
  const severity = navigation.values.severity ?? "all";
  const state = navigation.values.state ?? "open";
  const filtered = useMemo(() => issues.filter((issue) => {
    const haystack = `${issue.title} ${issue.rule_uid} ${issue.description}`.toLowerCase();
    return haystack.includes(search.toLowerCase()) &&
      (severity === "all" || issue.severity === severity) &&
      (state === "all" || issue.state === state);
  }), [issues, search, severity, state]);
  const evaluation = aggregateIssueEvaluations(evaluations);
  const confirmed = evaluations.reduce((total, item) => total + item.confirmed_issues, 0);
  const incomplete = evaluations.reduce((total, item) => total + item.incomplete_candidates, 0);
  const evaluated = evaluation !== null;
  const correlationComplete = evaluation?.state === "complete";
  const correlationCoverageDetail = !evaluation
    ? "Awaiting evaluation"
    : correlationComplete
      ? "All rule inputs evaluated"
      : incomplete > 0
        ? `${incomplete} incomplete candidate${incomplete === 1 ? "" : "s"}`
        : "Some rule inputs have incomplete coverage";
  const emptyIssueDetail = !evaluated
    ? "Run the deterministic issue evaluator after collecting inventory and findings."
    : correlationComplete
      ? "Current evidence was evaluated; no deterministic path or sequence met an issue rule."
      : "No issue currently meets the evidence threshold; incomplete rule inputs are identified above.";

  return <div className="page-stack issues-page">
    <section className="page-intro"><div><span className="eyebrow">CONFIRMED CONSEQUENCES</span><h2>Prioritize what can actually happen.</h2><p>Denali combines independently observed inventory, findings, relationships, detections, and activity only when exact identifiers and explicit evidence support the conclusion.</p></div><div className="result-count"><strong>{evaluated ? summary.by_state.open ?? 0 : "N/A"}</strong><span>{evaluated ? "open issues" : "issue evaluation"}</span></div></section>
    <section className="issue-metric-grid">
      <FindingMetric severity="critical" count={evaluated ? summary.open_by_severity.critical ?? 0 : "N/A"} />
      <FindingMetric severity="high" count={evaluated ? summary.open_by_severity.high ?? 0 : "N/A"} />
      <div className="issue-signal-card"><span className="issue-signal-icon confirmed"><Gauge /></span><div><span>Confirmed issues</span><strong>{evaluated ? confirmed : "N/A"}</strong><small>{evaluated ? "Paths and temporal correlations" : "Not evaluated"}</small></div></div>
      <div className="issue-signal-card"><span className={`issue-signal-icon ${correlationComplete ? "complete" : "attention"}`}>{correlationComplete ? <ShieldCheck /> : <CircleHelp />}</span><div><span>Correlation coverage</span><strong>{evaluation ? titleCase(evaluation.state) : "Not run"}</strong><small>{correlationCoverageDetail}</small></div></div>
    </section>
    <section className={`issue-coverage-banner ${evaluation?.state ?? "unknown"}`}>
      {evaluation?.state === "complete" ? <CircleCheck /> : <CircleHelp />}
      <div><strong>{correlationComplete ? "Correlation evaluation is complete" : evaluation ? "Correlation coverage is partial" : "Correlation has not been evaluated"}</strong><span>{evaluation?.detail ?? "Every displayed issue is evidence-bearing. Graph paths require active edges; temporal issues require exact identity and sequence."}</span></div>
      {evaluation && <small>{formatTime(evaluation.evaluated_at)}</small>}
    </section>
    <section className="panel issues-panel">
      <div className="filterbar">
        <label className="search-field"><Search size={18} /><input value={search} onChange={(event) => navigation.set("q", event.target.value, "", "replace")} placeholder="Search issue, rule, or consequence…" /></label>
        <label className="select-field"><CircleAlert size={16} /><select value={severity} onChange={(event) => navigation.set("severity", event.target.value, "all")}><option value="all">All severities</option>{SEVERITY_ORDER.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}</select></label>
        <label className="select-field"><ListFilter size={16} /><select value={state} onChange={(event) => navigation.set("state", event.target.value, "open")}><option value="all">All states</option><option value="open">Open</option><option value="unknown">Unknown</option><option value="resolved">Resolved</option></select></label>
        {(search || severity !== "all" || state !== "open") && <button className="clear-button" onClick={() => navigation.clear(["q", "severity", "state"])}>Reset</button>}
      </div>
      <div className="issues-table" role="table" aria-label="AI issues and attack paths">
        <div className="issues-table-head" role="row"><span>Issue</span><span>Severity</span><span>State</span><span>Context</span><span>Evidence</span><span>Last confirmed</span><span /></div>
        {filtered.map((issue) => <IssueTableRow key={issue.id} issue={issue} onClick={() => onOpenIssue(issue.id)} />)}
        {filtered.length === 0 && <div className="empty-state"><ShieldCheck /><strong>{issues.length === 0 ? (evaluated ? "No issue currently meets the evidence threshold" : "No confirmed issues") : "No issues match these filters"}</strong><span>{issues.length === 0 ? emptyIssueDetail : "Reset the filters or include resolved issues."}</span></div>}
      </div>
    </section>
    <p className="fixture-note"><ShieldCheck size={15} /> Findings, detections, and activity never create graph edges. Graph issues require active capability assertions; temporal issues require exact identity and a strict event sequence.</p>
  </div>;
}

function IssueTableRow({ issue, onClick }: { issue: Issue; onClick: () => void }) {
  const temporal = isTemporalIssue(issue);
  return <button className="issues-table-row" role="row" onClick={onClick}>
    <span className="issue-title-cell"><span className={`finding-icon severity-${issue.severity}`}>{temporal ? <Gauge size={18} /> : <Network size={18} />}</span><span><strong>{issue.title}</strong><small>{issue.rule_uid} · {temporal ? "Temporal cross-signal correlation" : "Deterministic graph correlation"}</small></span></span>
    <span><span className={`severity-badge ${issue.severity}`}>{titleCase(issue.severity)}</span></span>
    <span><span className={`issue-state ${issue.state}`}>{titleCase(issue.state)}</span></span>
    <span>{issue.asset_count} {temporal ? "exact app" : "assets"}</span>
    <span>{temporal ? `${issue.detection_count + issue.activity_count} signals` : `${issue.finding_count} findings`}</span>
    <span>{formatTime(issue.last_seen_at)}</span><span><ChevronRight size={17} /></span>
  </button>;
}

function IssueDrawer({ issueId, tab, onTab, onClose }: { issueId: string; tab: IssueDetailTab; onTab: (tab: string) => void; onClose: () => void }) {
  const [detail, setDetail] = useState<IssueDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setDetail(null); setError(null);
    api.issue(issueId).then(setDetail).catch((cause) => setError(cause instanceof Error ? cause.message : "Unable to load issue"));
  }, [issueId]);

  useEffect(() => {
    if (detail && tab === "path" && detail.path_edges.length === 0) onTab("overview");
  }, [detail, onTab, tab]);

  return <div className="drawer-layer"><button className="drawer-scrim" onClick={onClose} aria-label="Close issue detail" /><aside className="resource-drawer issue-drawer" aria-label="Issue detail">
    {!detail && !error ? <LoadingState compact /> : error ? <ErrorState message={error} subject="issue" /> : detail && (() => {
      const temporal = isTemporalIssue(detail);
      const tabs: IssueDetailTab[] = detail.path_edges.length > 0 ? ["overview", "path", "evidence"] : ["overview", "evidence"];
      const evidenceCount = detail.findings.length + detail.path_edges.length + detail.detections.length + detail.activities.length;
      return <>
      <div className="drawer-header issue-drawer-header"><button className="drawer-close" onClick={onClose}><X /></button><span className={`finding-icon large severity-${detail.severity}`}>{temporal ? <Gauge /> : <Network />}</span><div><span>{temporal ? "CROSS-SIGNAL SECURITY ISSUE" : "CONFIRMED SECURITY ISSUE"}</span><h2>{detail.title}</h2><p>{detail.rule_uid}</p></div><span className={`severity-badge ${detail.severity}`}>{titleCase(detail.severity)}</span></div>
      <div className="finding-summary-strip"><span className={`issue-state ${detail.state}`}>{titleCase(detail.state)}</span><span><strong>{Math.round(detail.confidence * 100)}%</strong> evidence confidence</span>{temporal ? <><span><strong>{detail.detections.length}</strong> detection</span><span><strong>{detail.activities.length}</strong> later activities</span></> : <><span><strong>{detail.findings.length}</strong> findings</span><span><strong>{detail.path_edges.length}</strong> confirmed edges</span></>}</div>
      <div className="drawer-tabs">{tabs.map((item) => <button key={item} className={tab === item ? "active" : ""} onClick={() => onTab(item)}>{titleCase(item)}{item === "path" && <small>{detail.path_nodes.length}</small>}{item === "evidence" && <small>{evidenceCount}</small>}</button>)}</div>
      <div className="drawer-content">
        {tab === "overview" ? <IssueOverview detail={detail} /> : tab === "path" ? <IssuePath detail={detail} /> : <IssueEvidence detail={detail} />}
      </div>
    </>;
    })()}
  </aside></div>;
}

function IssueOverview({ detail }: { detail: IssueDetail }) {
  const temporal = isTemporalIssue(detail);
  const scopes = Array.isArray(detail.attributes.high_impact_scopes) ? detail.attributes.high_impact_scopes.map(String) : [];
  return <div className="detail-stack">
    <div className="issue-narrative"><span>WHY THIS IS AN ISSUE</span><p>{detail.description}</p></div>
    {temporal && <DetailSection title="Observed sequence"><div className="issue-chronology">
      {detail.detections.map((detection) => <div className="issue-chronology-step" key={detection.id}><span className="issue-chronology-icon"><Gauge /></span><div><small>1 · HIGH-IMPACT CONSENT</small><strong>{detection.title}</strong><p>{formatTime(detection.last_seen_at)}{scopes.length ? ` · ${scopes.join(", ")}` : ""}</p></div></div>)}
      {detail.activities.map((activity) => <div className="issue-chronology-step" key={activity.id}><span className="issue-chronology-icon"><Clock3 /></span><div><small>2 · SUBSEQUENT SUCCESSFUL SIGN-IN</small><strong>{activity.title}</strong><p>{formatTime(activity.occurred_at)}{activity.actors.length ? ` · ${activity.actors.map((actor) => actor.display_name ?? actor.external_uid).join(", ")}` : ""}</p></div></div>)}
      <div className="issue-chronology-limit"><CircleHelp /><span>This proves an exact-app consent event followed by later successful use. It does not prove those permissions were exercised or that the actor had malicious intent.</span></div>
    </div></DetailSection>}
    <DetailSection title="Risk and impact"><p className="finding-copy">{detail.risk}</p></DetailSection>
    <DetailSection title="Recommended remediation"><p className="finding-copy">{detail.remediation}</p></DetailSection>
    <DetailSection title="Correlation properties"><div className="property-grid"><Property label="Rule" value={detail.rule_uid} mono /><Property label={temporal ? "Correlation status" : "Path status"} value={titleCase(String(detail.attributes.path_status ?? "unknown"))} /><Property label="Confidence" value={`${Math.round(detail.confidence * 100)}%`} /><Property label="State" value={titleCase(detail.state)} /><Property label="First confirmed" value={formatTime(detail.first_seen_at)} /><Property label="Last evaluated" value={formatTime(detail.last_evaluated_at)} /></div></DetailSection>
    {detail.findings.length > 0 && <DetailSection title="Contributing findings"><div className="issue-finding-list">{detail.findings.map((finding) => <div key={finding.id}><span className={`finding-icon severity-${finding.severity}`}><CircleAlert /></span><span><strong>{finding.title}</strong><small>{titleCase(finding.role)} · {finding.rule_uid}</small></span><span className={`severity-badge ${finding.severity}`}>{titleCase(finding.severity)}</span></div>)}</div></DetailSection>}
  </div>;
}

function IssuePath({ detail }: { detail: IssueDetail }) {
  const byRole = Object.fromEntries(detail.path_nodes.map((node) => [node.role, node]));
  return <div className="detail-stack">
    <div className="evidence-principle"><Network /><div><strong>Confirmed capability path</strong><p>Every line below is an active relationship assertion. A finding reference cannot appear as an edge.</p></div></div>
    <div className="issue-path-graph">
      <IssueGraphNode node={byRole.agent} />
      <div className="issue-path-branches">
        <div><span className="graph-edge-label">RUNS AS</span><IssueGraphNode node={byRole.execution_identity} /></div>
        <div><span className="graph-edge-label">CAN INVOKE</span><IssueGraphNode node={byRole.write_tool} /><span className="graph-edge-label inline">CAN WRITE</span><IssueGraphNode node={byRole.sensitive_data} /></div>
      </div>
    </div>
    <DetailSection title="Edge assertions"><div className="issue-edge-list">{detail.path_edges.map((edge) => <div key={edge.id}><span><Network /></span><div><strong>{titleCase(edge.kind)}</strong><small>{titleCase(edge.assertion_type)} · {Math.round(edge.confidence * 100)}% confidence</small></div><em>{titleCase(edge.category)}</em></div>)}</div></DetailSection>
  </div>;
}

function IssueGraphNode({ node }: { node?: IssueDetail["path_nodes"][number] }) {
  if (!node) return null;
  const itemMeta = meta(node.kind); const Icon = itemMeta.icon;
  return <div className="issue-graph-node"><span className={`asset-icon ${itemMeta.color}`}><Icon /></span><span><small>{titleCase(node.role)}</small><strong>{node.display_name ?? shortKey(node.natural_key)}</strong><code>{node.natural_key}</code></span></div>;
}

function IssueEvidence({ detail }: { detail: IssueDetail }) {
  const evidenceCount = detail.findings.length + detail.path_edges.length + detail.detections.length + detail.activities.length;
  return <div className="detail-stack">
    <div className="evidence-principle"><ShieldCheck /><div><strong>{evidenceCount} independent evidence links</strong><p>The issue stores references to source findings, relationship assertions, runtime detections, and activity observations; it does not copy or invent their evidence.</p></div></div>
    {detail.findings.length > 0 && <DetailSection title="Finding evidence"><div className="issue-evidence-list">{detail.findings.map((finding) => <div key={finding.id}><span>{titleCase(finding.role)}</span><strong>{finding.title}</strong><code>{finding.evidence.locator}</code></div>)}</div></DetailSection>}
    {detail.path_edges.length > 0 && <DetailSection title="Relationship evidence"><div className="issue-evidence-list">{detail.path_edges.map((edge) => <div key={edge.id}><span>{titleCase(edge.kind)}</span><strong>{titleCase(edge.assertion_type)} · {Math.round(edge.confidence * 100)}% confidence</strong><code>{edge.evidence.locator}</code></div>)}</div></DetailSection>}
    {detail.detections.length > 0 && <DetailSection title="Detection evidence"><div className="issue-evidence-list">{detail.detections.map((detection) => <div key={detection.id}><span>{titleCase(detection.role)}</span><strong>{detection.title}</strong><code>{detection.rule_uid} · last seen {formatTime(detection.last_seen_at)}</code></div>)}</div></DetailSection>}
    {detail.activities.length > 0 && <DetailSection title="Activity evidence"><div className="issue-evidence-list">{detail.activities.map((activity) => <div key={activity.id}><span>{titleCase(activity.role)}</span><strong>{activity.title} · {formatTime(activity.occurred_at)}</strong><code>{activity.evidence.locator}{activity.actors.length ? ` · ${activity.actors.map((actor) => actor.display_name ?? actor.external_uid).join(", ")}` : ""}</code></div>)}</div></DetailSection>}
  </div>;
}

function CodeToCloud({
  deployments,
  observations,
  coverage,
  onOpenAsset,
  onOpenFinding,
  onOpenVulnerability,
}: {
  deployments: CodeToCloudDeployment[];
  observations: CodeToCloudObservation[];
  coverage: Coverage[];
  onOpenAsset: (id: string) => void;
  onOpenFinding: (id: string) => void;
  onOpenVulnerability: (id: string) => void;
}) {
  const repositoryCount = new Set(deployments.map((item) => item.repository_id)).size;
  const modelCount = new Set(
    deployments.flatMap((item) => item.models.map((model) => model.id)),
  ).size;
  const correlationTotals = observations.reduce(
    (total, observation) => ({
      declarations: total.declarations + (observation.correlation_summary?.declarations ?? 0),
      proven: total.proven + (observation.correlation_summary?.proven ?? 0),
      ambiguous: total.ambiguous + (observation.correlation_summary?.ambiguous ?? 0),
      unmatched: total.unmatched + (observation.correlation_summary?.unmatched ?? 0),
    }),
    { declarations: 0, proven: 0, ambiguous: 0, unmatched: 0 },
  );
  const latestCloudCollection = coverage
    .filter((item) => ["denali.aws_deployments", "denali.azure_deployments", "denali.gcp_deployments"].includes(item.connector_id))
    .reduce<string | null>((latest, item) => !latest || item.collected_at > latest ? item.collected_at : latest, null);
  const latestAnalysis = observations.reduce<string | null>(
    (latest, item) => item.analysis_collected_at && (!latest || item.analysis_collected_at > latest) ? item.analysis_collected_at : latest,
    null,
  );
  const correlationStale = Boolean(latestCloudCollection && (!latestAnalysis || latestCloudCollection > latestAnalysis));

  return <div className="page-stack code-to-cloud-page">
    <section className="page-intro">
      <div><span className="eyebrow">EVIDENCE-LED LINEAGE</span><h2>Trace AI from source to runtime.</h2><p>Denali joins source-controlled deployment declarations to independently observed cloud workloads using exact, reviewable identifiers.</p></div>
      <div className="result-count"><strong>{deployments.length}</strong><span>proven deployments</span></div>
    </section>

    <section className="lineage-metric-grid">
      <div className="lineage-metric"><span className="lineage-metric-icon repository"><Code2 /></span><div><small>Repositories</small><strong>{repositoryCount}</strong><em>Source-controlled systems</em></div></div>
      <div className="lineage-metric"><span className="lineage-metric-icon workload"><Activity /></span><div><small>Deployed workloads</small><strong>{deployments.length}</strong><em>Observed in cloud control planes</em></div></div>
      <div className="lineage-metric"><span className="lineage-metric-icon model"><BrainCircuit /></span><div><small>Related models</small><strong>{modelCount}</strong><em>Observed runtime + declared source</em></div></div>
      <div className="lineage-metric"><span className="lineage-metric-icon identity"><Fingerprint /></span><div><small>Execution identities</small><strong>{deployments.filter((item) => item.identity).length}</strong><em>Independently observed roles</em></div></div>
    </section>

    <section className={`lineage-trust-banner ${correlationStale ? "attention" : ""}`}>
      {correlationStale ? <CircleHelp /> : <ShieldCheck />}
      <div><strong>{deployments.length} deterministic deployment links</strong><p>{correlationStale ? "Cloud inventory is newer than repository analysis. Automatic source re-correlation is pending; current unmatched counts may be stale." : "Each link requires literal source identifiers to match independently observed, provider-scoped runtime identifiers. Shared model names can corroborate a link, but never create one."}</p></div>
      <span>{correlationStale ? "RE-CORRELATION PENDING" : deployments.length > 0 ? "EXACT IDENTIFIER MATCHES" : "NO LINKS EMITTED"}</span>
    </section>

    <section className="panel correlation-observability">
      <div className="correlation-observability-head"><div><span className="eyebrow">CORRELATION COVERAGE</span><h3>Every candidate has a disposition.</h3><p>Source collection and analysis health stay separate from proven deployment links.</p></div><div><strong>{correlationTotals.declarations}</strong><span>declarations evaluated</span></div></div>
      <div className="correlation-status-grid"><div className="proven"><small>Proven</small><strong>{correlationTotals.proven}</strong><span>Exact code + control-plane join</span></div><div className="ambiguous"><small>Ambiguous</small><strong>{correlationTotals.ambiguous}</strong><span>No relationship emitted</span></div><div><small>Unmatched</small><strong>{correlationTotals.unmatched}</strong><span>No exact current identifier match</span></div><div><small>Repositories</small><strong>{observations.length}</strong><span>{observations.filter((item) => item.source_state === "failed" || item.analysis_state === "failed").length} failed collections</span></div></div>
      {observations.length > 0 ? <div className="correlation-observation-list">{observations.map((observation) => <details key={`${observation.connection_id}:${observation.repository_natural_key}`} open={observation.source_state === "failed" || observation.analysis_state === "partial" || observation.analysis_state === "failed"}><summary><span className={`correlation-observation-state ${observation.source_state === "failed" || observation.analysis_state === "failed" ? "failed" : observation.analysis_state === "partial" ? "partial" : "complete"}`}>{observation.source_state === "failed" || observation.analysis_state === "failed" ? <CircleAlert /> : observation.analysis_state === "partial" ? <CircleHelp /> : <CircleCheck />}</span><span><strong>{observation.repository_name ?? observation.repository_natural_key}</strong><small>{observation.evidence?.payload.commit ? `Revision ${String(observation.evidence.payload.commit).slice(0, 12)}` : "Revision unavailable"}</small></span><span className="correlation-observation-counts"><b>{observation.correlation_summary?.proven ?? 0} proven</b><small>{observation.correlation_summary?.ambiguous ?? 0} ambiguous · {observation.correlation_summary?.unmatched ?? 0} unmatched</small></span></summary><div className="correlation-candidates">{observation.source_detail && <p><CircleAlert /> Source: {collectionDiagnostic(observation.source_detail)}</p>}{observation.analysis_detail && <p><CircleHelp /> Analysis: {collectionDiagnostic(observation.analysis_detail)}</p>}{observation.correlation_candidates.map((candidate, index) => <div key={`${candidate.source_path}:${candidate.source_line}:${index}`} className={candidate.status}><span>{candidate.status === "proven" ? <CircleCheck /> : candidate.status === "ambiguous" ? <CircleHelp /> : <CircleAlert />}</span><div><strong>{candidate.deployment_identifier || candidate.construct_id}</strong>{candidate.resolution_detail && <small>{candidate.resolution_detail}</small>}<small>{titleCase(candidate.service)} · {candidate.source_path}:{candidate.source_line}</small><code>{candidate.matched_workloads.length > 0 ? candidate.matched_workloads.join(" · ") : "No exact observed workload match"}</code></div><b>{titleCase(candidate.status)}</b></div>)}</div></details>)}</div> : <div className="correlation-observability-empty"><CircleHelp /><span><strong>No repository analysis recorded</strong><small>Use Collect source & correlate on a configured GitHub connection.</small></span></div>}
    </section>

    {deployments.length === 0 ? <section className="panel empty-state"><CloudCog /><strong>No proven deployments yet</strong><span>{noDeploymentExplanation(correlationTotals.declarations, Boolean(latestCloudCollection))}</span></section> : <section className="deployment-list">
      {deployments.map((deployment) => <DeploymentCard key={deployment.id} deployment={deployment} onOpenAsset={onOpenAsset} onOpenFinding={onOpenFinding} onOpenVulnerability={onOpenVulnerability} />)}
    </section>}

    <p className="fixture-note"><ShieldCheck size={15} /> Code-to-cloud edges are lineage assertions, not security issues. Denali creates an issue only after separate evidence proves a harmful consequence.</p>
  </div>;
}

function DeploymentCard({
  deployment,
  onOpenAsset,
  onOpenFinding,
  onOpenVulnerability,
}: {
  deployment: CodeToCloudDeployment;
  onOpenAsset: (id: string) => void;
  onOpenFinding: (id: string) => void;
  onOpenVulnerability: (id: string) => void;
}) {
  const sourcePath = stringValue(deployment.attributes.source_path) ?? stringValue(deployment.evidence.payload.source_path);
  const sourceLine = stringValue(deployment.attributes.source_line) ?? stringValue(deployment.evidence.payload.source_line);
  const entry = stringValue(deployment.attributes.entry) ?? stringValue(deployment.evidence.payload.entry);
  const service = stringValue(deployment.workload_attributes.service) ?? "cloud workload";
  const logicalId = stringValue(deployment.workload_attributes.logical_id) ?? stringValue(deployment.evidence.payload.observed_logical_id);
  const location = stringValue(deployment.workload_attributes.region)
    ?? stringValue(deployment.workload_attributes.location);
  const cloudScope = stringValue(deployment.workload_attributes.account_id)
    ?? stringValue(deployment.workload_attributes.subscription_id)
    ?? stringValue(deployment.workload_attributes.project)
    ?? stringValue(deployment.workload_attributes.project_id)
    ?? stringValue(deployment.workload_attributes.project_number);
  const artifactIdentityStatus = stringValue(deployment.attributes.artifact_identity_status) ?? "not_evaluated";
  const deploymentAssetId = stringValue(deployment.attributes.deployment_asset_id);
  const manifestPath = stringValue(deployment.attributes.cdk_manifest_path);
  const repositoryRevision = stringValue(deployment.attributes.repository_revision) ?? stringValue(deployment.evidence.payload.repository_revision);
  const artifactFindings = deployment.code_findings.filter((finding) => finding.applicability === "artifact_included");
  const repositoryOnlyFindings = deployment.code_findings.filter((finding) => finding.applicability !== "artifact_included");
  const vulnerabilityCoverage = deployment.vulnerability_coverage;
  const vulnerabilityArtifactStatus = vulnerabilityCoverage?.artifact_identity_status ?? "not_evaluated";
  const vulnerabilityCount = deployment.artifact_vulnerability_count;
  const vulnerabilityIdCount = deployment.artifact_vulnerability_id_count;
  const visibleVulnerabilityCount = deployment.artifact_vulnerabilities.length;

  return <article className="panel deployment-card">
    <header className="deployment-card-head">
      <div><span className="eyebrow">CORRELATED DEPLOYMENT</span><h3>{deployment.workload_name}</h3><p>{deployment.repository_name} → {titleCase(service)}</p></div>
      <span className="deterministic-badge"><Check /> Identifiers matched</span>
    </header>

    <div className="lineage-flow" aria-label={`Deployment path from ${deployment.repository_name} to ${deployment.workload_name}`}>
      {deployment.agent
        ? <LineageNode icon={Bot} color="coral" label="Agent from code" title={deployment.agent.display_name} detail={`${deployment.repository_name} · ${sourcePath ? `${sourcePath}${sourceLine ? `:${sourceLine}` : ""}` : "source observed"}`} onClick={() => onOpenAsset(deployment.agent!.id)} />
        : <LineageNode icon={Code2} color="slate" label="Source repository" title={deployment.repository_name} detail={sourcePath ? `${sourcePath}${sourceLine ? `:${sourceLine}` : ""}` : deployment.repository_natural_key} onClick={() => onOpenAsset(deployment.repository_id)} />}
      <span className="lineage-arrow"><span>DEPLOYS</span><ChevronRight /></span>
      <LineageNode icon={Activity} color="coral" label={titleCase(service)} title={deployment.workload_name} detail={logicalId ?? deployment.workload_natural_key} onClick={() => onOpenAsset(deployment.workload_id)} />
      <span className="lineage-arrow"><span>RUNS AS</span><ChevronRight /></span>
      {deployment.identity ? <LineageNode icon={Fingerprint} color="violet" label="Execution identity" title={deployment.identity.display_name} detail={`${titleCase(deployment.identity.assertion_type)} · ${Math.round(deployment.identity.confidence * 100)}%`} onClick={() => onOpenAsset(deployment.identity!.id)} /> : <div className="lineage-node unknown"><span className="asset-icon slate"><CircleHelp /></span><span><small>Execution identity</small><strong>Not observed</strong><code>Coverage remains explicit</code></span></div>}
      <span className="lineage-arrow"><span>CALLS</span><ChevronRight /></span>
      <div className="lineage-node-group">
        {deployment.models.length > 0
          ? deployment.models.map((model) => <LineageNode key={model.id} icon={BrainCircuit} color="violet" label={model.relationship_source === "workload" ? "Runtime model" : "Model from code"} title={model.display_name} detail={`${titleCase(model.assertion_type)} · ${Math.round(model.confidence * 100)}%`} onClick={() => onOpenAsset(model.id)} compact />)
          : <div className="lineage-node unknown"><span className="asset-icon slate"><CircleHelp /></span><span><small>Runtime model</small><strong>Not observed</strong><code>No exact workload model edge</code></span></div>}
      </div>
    </div>

    <div className="deployment-evidence-grid">
      <div><span>Source declaration</span><strong>{sourcePath ?? "Unknown source path"}{sourceLine ? `:${sourceLine}` : ""}</strong><small>{entry ? `Entry ${entry}` : "Literal deployment declaration"}</small></div>
      <div><span>Observed runtime</span><strong>{[cloudScope, location].filter(Boolean).join(" · ") || "Cloud control plane"}</strong><small>{logicalId ?? deployment.workload_natural_key}</small></div>
      <div><span>Evidence class</span><strong>{titleCase(deployment.assertion_type)} · {Math.round(deployment.confidence * 100)}%</strong><small>Independent code and control-plane observations</small></div>
    </div>

    {(deployment.tools ?? []).length > 0 ? <div className="declared-action-surface">
      <div className="declared-action-head"><Zap /><div><strong>Declared tool and action surface</strong><span>Static source call sites show what the agent is coded to invoke. These declarations are not presented as proof that an action executed.</span></div><b>NOT OBSERVED</b></div>
      <div className="declared-action-grid">
        {deployment.tools.map((tool) => <div className="declared-action" key={tool.id}>
          <button onClick={() => onOpenAsset(tool.id)}><span className="asset-icon amber"><Zap /></span><span><small>{tool.provider ? titleCase(tool.provider) : "Declared tool"}</small><strong>{tool.display_name}</strong><code>{tool.operation ?? tool.natural_key}</code></span><ChevronRight /></button>
          {tool.actions.map((action) => <button className="declared-action-target" key={action.relationship_id} onClick={() => onOpenAsset(action.target_id)}><span>{titleCase(action.kind)}</span><strong>{action.target_name}</strong><small>{action.operation ?? titleCase(action.target_kind)} · declared</small></button>)}
        </div>)}
      </div>
    </div> : null}

    <div className="deployment-provenance">
      {artifactIdentityStatus === "matched" ? <div className="provenance-callout matched"><PackageCheck /><div><strong>Deployment artifact identity matched</strong><span>The live CDK asset locator exactly matches asset <code>{deploymentAssetId ?? "recorded in the manifest"}</code>{manifestPath ? <> in <code>{manifestPath}</code></> : null}. This compares artifact identity—not runtime execution.</span></div></div> : <div className="provenance-callout unknown"><CircleHelp /><div><strong>Deployment artifact identity {artifactIdentityStatus === "not_matched" ? "not matched locally" : "not evaluated"}</strong><span>{artifactIdentityStatus === "not_matched" ? "No exact live locator was found in the inspected local CDK manifests. This is not proof of deployment drift." : "Denali lacks either an exact live deployment locator or a local CDK asset manifest for comparison."}</span></div></div>}
      <div className="provenance-callout unattested"><GitBranch /><div><strong>Source revision unattested</strong><span>The deployed artifact contains no independently verifiable Git revision. Checkout <code>{repositoryRevision ?? "unknown"}</code> is analysis context, not proof of what is running.</span></div></div>
    </div>

    <div className={`artifact-vulnerabilities ${vulnerabilityArtifactStatus}`}>
      <div className="artifact-vulnerabilities-head">
        {vulnerabilityArtifactStatus === "matched" ? <PackageCheck /> : <CircleHelp />}
        <div>
          <strong>{vulnerabilityArtifactStatus === "matched"
            ? vulnerabilityCoverage?.state === "complete"
              ? vulnerabilityCount > 0
                ? `${vulnerabilityCount} vulnerable component occurrence${vulnerabilityCount === 1 ? "" : "s"} across ${vulnerabilityIdCount} vulnerabilit${vulnerabilityIdCount === 1 ? "y" : "ies"}`
                : "Artifact vulnerability scan complete · no vulnerable components reported"
              : `Artifact vulnerability scan ${vulnerabilityCoverage?.state ?? "unknown"}`
            : vulnerabilityArtifactStatus === "not_matched"
              ? "Latest vulnerability scan does not match this deployment artifact"
              : "Deployment artifact has not been vulnerability-scanned"}</strong>
          <span>{vulnerabilityArtifactStatus === "matched"
            ? `The scanner reported the exact deployed artifact ${vulnerabilityCoverage?.artifact_identity_method === "exact_digest" ? "digest" : "locator"}. Component presence does not prove runtime execution.${vulnerabilityCoverage?.state !== "complete" ? " Coverage is incomplete, so absence is not a safety claim." : ""}`
            : vulnerabilityArtifactStatus === "not_matched"
              ? "The scanner subject and live deployment identity differ. Denali will not assign those results to this workload."
              : "No scanner-reported artifact identity has been correlated with this live deployment."}</span>
          {vulnerabilityCoverage ? <code>{vulnerabilityCoverage.artifact_locator}</code> : null}
        </div>
      </div>
      {vulnerabilityArtifactStatus === "matched" && visibleVulnerabilityCount > 0 ? <div className="artifact-vulnerability-list">
        {deployment.artifact_vulnerabilities.map((vulnerability) => <button key={vulnerability.id} onClick={() => onOpenVulnerability(vulnerability.id)}>
          <span className={`finding-icon severity-${vulnerability.severity}`}><Bug /></span>
          <span><strong>{vulnerability.vulnerability_id}{vulnerability.component_name ? ` in ${vulnerability.component_name}` : ""}</strong><small>{vulnerability.component_purl ?? vulnerability.title ?? "Scanner-reported component match"}{vulnerability.fixed_versions.length > 0 ? ` · Fix ${vulnerability.fixed_versions.join(", ")}` : ""}</small></span>
          <span className={`severity-badge ${vulnerability.severity}`}>{titleCase(vulnerability.severity)}</span><ChevronRight />
        </button>)}
        {vulnerabilityCount > visibleVulnerabilityCount ? <p className="artifact-vulnerability-overflow">Showing the {visibleVulnerabilityCount} highest-severity component occurrences. Open AI vulnerabilities to review all {vulnerabilityCount}.</p> : null}
      </div> : null}
    </div>

    <div className="artifact-findings">
      <div className="artifact-findings-head"><FileCode2 /><div><strong>{artifactFindings.length} source configuration finding call site{artifactFindings.length === 1 ? "" : "s"} included in this artifact</strong><span>Denali traced literal local-module imports from the declared bundle entry. This proves code inclusion—not that runtime execution reached the call.</span></div></div>
      {artifactFindings.length > 0 ? <div className="repository-finding-list">{artifactFindings.map((finding) => <FindingApplicabilityRow key={finding.id} finding={finding} onOpenFinding={onOpenFinding} showChain />)}</div> : <p>No open repository finding was traced into this artifact.</p>}
    </div>

    {repositoryOnlyFindings.length > 0 ? <div className="repository-findings">
      <div className="repository-findings-head"><CircleHelp /><div><strong>Repository-only context</strong><span>These call sites exist in the repository but are not reachable from this artifact's declared entry. They are not assigned to this workload.</span></div></div>
      <div className="repository-finding-list">{repositoryOnlyFindings.map((finding) => <FindingApplicabilityRow key={finding.id} finding={finding} onOpenFinding={onOpenFinding} />)}</div>
    </div> : null}
  </article>;
}

function FindingApplicabilityRow({
  finding,
  onOpenFinding,
  showChain = false,
}: {
  finding: CodeToCloudDeployment["code_findings"][number];
  onOpenFinding: (id: string) => void;
  showChain?: boolean;
}) {
  const location = finding.source_path ? `${finding.source_path}${finding.source_line ? `:${finding.source_line}` : ""}` : "Unknown source location";
  const chain = showChain && finding.import_chain?.length ? finding.import_chain.join(" → ") : null;
  return <button onClick={() => onOpenFinding(finding.id)}><span className={`finding-icon severity-${finding.severity}`}><CircleAlert /></span><span><strong>{finding.title}</strong><small>{finding.rule_uid} · {location}</small>{chain ? <small className="import-chain">Bundle path: {chain}</small> : null}</span><span className={`severity-badge ${finding.severity}`}>{titleCase(finding.severity)}</span><ChevronRight /></button>;
}

function LineageNode({
  icon: Icon,
  color,
  label,
  title,
  detail,
  onClick,
  compact = false,
}: {
  icon: LucideIcon;
  color: string;
  label: string;
  title: string;
  detail: string;
  onClick: () => void;
  compact?: boolean;
}) {
  return <button className={`lineage-node ${compact ? "compact" : ""}`} onClick={onClick}><span className={`asset-icon ${color}`}><Icon /></span><span><small>{label}</small><strong>{title}</strong><code>{detail}</code></span><ChevronRight /></button>;
}

function stringValue(value: unknown): string | null {
  if (typeof value === "string" && value.length > 0) return value;
  if (typeof value === "number") return String(value);
  return null;
}

const ACTIVITY_META: Record<RuntimeActivity["category"], { label: string; icon: LucideIcon; color: string }> = {
  model_invocation: { label: "Model invocation", icon: BrainCircuit, color: "violet" },
  agent_invocation: { label: "Agent invocation", icon: Bot, color: "coral" },
  retrieval: { label: "Retrieval", icon: Database, color: "green" },
  tool_invocation: { label: "Tool invocation", icon: Zap, color: "amber" },
  ai_app_sign_in: { label: "AI app sign-in", icon: Fingerprint, color: "violet" },
  admin_change: { label: "Admin change", icon: CloudCog, color: "blue" },
  data_access: { label: "Data access", icon: Database, color: "green" },
  other: { label: "Other activity", icon: Activity, color: "slate" },
};

const ENTRA_PLANES = {
  applications: "entra_ai_application_inventory",
  delegated: "entra_oauth_delegated_grants",
  applicationPermissions: "entra_application_permissions",
  signIns: "entra_ai_signins",
  audits: "entra_ai_directory_audits",
} as const;

const GOOGLE_WORKSPACE_PLANES = {
  gemini: "google_workspace_gemini_activity",
  oauth: "google_workspace_oauth_activity",
} as const;

function ShadowAiPage({
  assets,
  activities,
  coverage,
  navigation,
  onOpenAsset,
  onOpenActivity,
}: {
  assets: Asset[];
  activities: RuntimeActivity[];
  coverage: Coverage[];
  navigation: FilterNavigation;
  onOpenAsset: (id: string) => void;
  onOpenActivity: (id: string) => void;
}) {
  const search = navigation.values.q ?? "";
  const category = navigation.values.category ?? "all";
  const governance = navigation.values.governance ?? "all";
  const connection = navigation.values.connection ?? "latest";
  const allApplications = useMemo(
    () => assets.filter((asset) => asset.kind === "ai_application"),
    [assets],
  );
  const allDirectoryActivity = useMemo(
    () => activities.filter(
      (item) => item.provider === "Microsoft Entra" || item.provider === "Google Workspace",
    ),
    [activities],
  );
  const applicationCoverage = useMemo(
    () => coverage
      .filter((item) =>
        (item.connector_id === "denali.entra_ai" && item.plane === ENTRA_PLANES.applications) ||
        (item.connector_id === "denali.google_workspace" && item.plane === GOOGLE_WORKSPACE_PLANES.oauth),
      )
      .sort((left, right) => right.collected_at.localeCompare(left.collected_at)),
    [coverage],
  );
  const connections = useMemo(
    () => [...new Set([
      ...allApplications.map((asset) => asset.connection_id),
      ...allDirectoryActivity.map((item) => item.connection_id),
    ].filter((value): value is string => value !== null))].sort(),
    [allApplications, allDirectoryActivity],
  );
  const latestActiveConnection = useMemo(
    () => [...allDirectoryActivity]
      .sort((left, right) => right.occurred_at.localeCompare(left.occurred_at))[0]?.connection_id ??
      applicationCoverage[0]?.connection_id ??
      connections[0],
    [allDirectoryActivity, applicationCoverage, connections],
  );
  const selectedConnection = connection === "all"
    ? undefined
    : connection === "latest"
      ? latestActiveConnection
      : connection;
  const applications = useMemo(
    () => allApplications.filter((asset) => !selectedConnection || asset.connection_id === selectedConnection),
    [allApplications, selectedConnection],
  );
  const categories = useMemo(
    () => [...new Set(applications.map((asset) => stringValue(asset.attributes?.catalog_category)).filter((value): value is string => value !== null))].sort(),
    [applications],
  );
  const filtered = useMemo(() => applications.filter((asset) => {
    const attributes = asset.attributes ?? {};
    const haystack = `${asset.display_name ?? ""} ${asset.natural_key} ${stringValue(attributes.catalog_name) ?? ""} ${stringValue(attributes.publisher_name) ?? ""}`.toLowerCase();
    return haystack.includes(search.toLowerCase()) &&
      (category === "all" || attributes.catalog_category === category) &&
      (governance === "all" || asset.governance_status === governance);
  }), [applications, category, governance, search]);
  const directoryActivity = useMemo(
    () => allDirectoryActivity.filter((item) => !selectedConnection || item.connection_id === selectedConnection),
    [allDirectoryActivity, selectedConnection],
  );
  const signIns = directoryActivity.filter((item) => item.category === "ai_app_sign_in");
  const adminChanges = directoryActivity.filter((item) => item.category === "admin_change");
  const workspaceOAuth = directoryActivity.filter((item) => item.activity_name.startsWith("google.workspace.oauth."));
  const workspaceGemini = directoryActivity.filter((item) => item.activity_name.startsWith("google.workspace.gemini."));
  const delegatedGrants = applications.reduce((total, asset) => total + attributeNumber(asset, "delegated_grant_count"), 0);
  const appPermissions = applications.reduce((total, asset) => total + attributeNumber(asset, "application_permission_count"), 0);
  const latestCoverage = useMemo(() => {
    const result = new Map<string, Coverage>();
    coverage.filter((item) => ["denali.entra_ai", "denali.google_workspace"].includes(item.connector_id) && (!selectedConnection || item.connection_id === selectedConnection)).forEach((item) => {
      const existing = result.get(item.plane);
      if (!existing || item.collected_at > existing.collected_at) result.set(item.plane, item);
    });
    return result;
  }, [coverage, selectedConnection]);
  const hasEntraBoundary = coverage.some(
    (item) => item.connector_id === "denali.entra_ai",
  );
  const hasWorkspaceBoundary = coverage.some(
    (item) => item.connector_id === "denali.google_workspace",
  );

  if (!hasEntraBoundary && !hasWorkspaceBoundary) {
    return <div className="page-stack shadow-ai-page">
      <section className="page-intro"><div><span className="eyebrow">ENTERPRISE AI APPLICATIONS</span><h2>AI application discovery is not configured for this workspace.</h2><p>No Microsoft Entra or Google Workspace evidence boundary has been declared, so Denali does not present missing collection as zero discovered applications.</p></div><div className="result-count"><strong>N/A</strong><span>directory application coverage</span></div></section>
      <section className="panel applicability-boundary"><CircleHelp /><div><span className="eyebrow">NOT ASSESSED</span><h3>No workforce directory is connected</h3><p>Connect Microsoft Entra or Google Workspace when workforce AI application discovery is in scope. Missing collection remains explicitly not assessed.</p></div></section>
      <section className="shadow-principle"><ShieldCheck /><div><strong>Other connected evidence remains available.</strong><span>Source, deployment, identity, model, component, posture, and runtime evidence remain independently reviewable.</span></div></section>
    </div>;
  }

  return <div className="page-stack shadow-ai-page">
    <section className="page-intro"><div><span className="eyebrow">ENTERPRISE AI APPLICATIONS</span><h2>See the AI your workforce has connected.</h2><p>Directory applications, consent, permissions, and observed use from Microsoft Entra and Google Workspace—catalog matches for review, never risk verdicts by themselves.</p></div><div className="result-count"><strong>{applications.length}</strong><span>catalog-matched AI applications</span><small>{categories.length} application categories</small></div></section>
    <section className="shadow-signal-grid">
      <ShadowSignal icon={AppWindow} label="AI applications" value={applications.length} detail="exact catalog matches" coverage={latestCoverage.get(ENTRA_PLANES.applications)} />
      <ShadowSignal icon={Link2} label={hasWorkspaceBoundary ? "OAuth observations" : "Delegated grants"} value={delegatedGrants + workspaceOAuth.length} detail={hasWorkspaceBoundary ? "catalog-matched authorization activity" : "user-context permissions"} coverage={latestCoverage.get(GOOGLE_WORKSPACE_PLANES.oauth) ?? latestCoverage.get(ENTRA_PLANES.delegated)} />
      <ShadowSignal icon={Fingerprint} label={hasEntraBoundary ? "Application permissions" : "Gemini actions"} value={hasEntraBoundary ? appPermissions : workspaceGemini.length} detail={hasEntraBoundary ? "non-human access" : "bounded feature-use events"} coverage={latestCoverage.get(ENTRA_PLANES.applicationPermissions) ?? latestCoverage.get(GOOGLE_WORKSPACE_PLANES.gemini)} />
      <ShadowSignal icon={Activity} label="Observed activity" value={directoryActivity.length} detail={`${signIns.length} sign-ins · ${adminChanges.length} changes`} coverage={latestCoverage.get(ENTRA_PLANES.signIns) ?? latestCoverage.get(GOOGLE_WORKSPACE_PLANES.gemini)} />
    </section>
    <section className="shadow-principle"><CircleHelp /><div><strong>A catalog match means “review this application.”</strong><span>Denali does not claim an application is unsanctioned, unsafe, or training on company data without separate evidence and policy.</span></div></section>
    <section className="panel shadow-app-panel">
      <div className="filterbar">
        <label className="search-field"><Search size={18} /><input value={search} onChange={(event) => navigation.set("q", event.target.value, "", "replace")} placeholder="Search application or publisher…" /></label>
        <label className="select-field"><Waypoints size={16} /><select value={connection} onChange={(event) => navigation.set("connection", event.target.value, "latest")}><option value="latest">Most recently active directory</option><option value="all">All connected directories</option>{connections.map((item) => <option value={item} key={item}>{directoryConnectionLabel(item)}</option>)}</select></label>
        <label className="select-field"><AppWindow size={16} /><select value={category} onChange={(event) => navigation.set("category", event.target.value, "all")}><option value="all">All categories</option>{categories.map((item) => <option value={item} key={item}>{titleCase(item)}</option>)}</select></label>
        <label className="select-field"><ShieldCheck size={16} /><select value={governance} onChange={(event) => navigation.set("governance", event.target.value, "all")}><option value="all">All governance</option><option value="approved">Approved</option><option value="unreviewed">Unreviewed</option><option value="unwanted">Unwanted</option></select></label>
        {(search || connection !== "latest" || category !== "all" || governance !== "all") && <button className="clear-button" onClick={() => navigation.clear(["q", "connection", "category", "governance"])}>Reset</button>}
      </div>
      <div className="shadow-app-table" role="table" aria-label="Enterprise AI applications">
        <div className="shadow-app-head" role="row"><span>Application</span><span>Category</span><span>Permissions</span><span>Publisher</span><span>Governance</span><span>Last seen</span><span /></div>
        {filtered.map((asset) => <ShadowApplicationRow key={asset.id} asset={asset} onClick={() => onOpenAsset(asset.id)} />)}
        {filtered.length === 0 && <div className="empty-state"><AppWindow /><strong>{applications.length === 0 ? "No AI applications have been collected" : "No applications match these filters"}</strong><span>{applications.length === 0 ? "Run a directory connector and inspect its coverage state." : "Reset the filters to see the full application inventory."}</span></div>}
      </div>
    </section>
    <section className="panel shadow-activity-panel">
      <PanelHeader eyebrow="OBSERVED USE" title="Recent directory AI activity" />
      <div className="runtime-table" role="table" aria-label="Recent directory AI activity">
        <div className="runtime-table-head" role="row"><span>Activity</span><span>Type</span><span>Outcome</span><span>Actor</span><span>Provider</span><span>Occurred</span><span /></div>
        {directoryActivity.slice(0, 8).map((item) => <RuntimeActivityRow key={item.id} item={item} onClick={() => onOpenActivity(item.id)} />)}
        {directoryActivity.length === 0 && <div className="empty-state"><Activity /><strong>No directory AI activity is currently visible</strong><span>Check each connected report plane before treating this as no use.</span></div>}
      </div>
    </section>
    <p className="fixture-note"><ShieldCheck size={15} /> Application discovery and runtime activity remain facts. Governance decisions and security findings are evaluated separately.</p>
  </div>;
}

function ShadowSignal({ icon: Icon, label, value, detail, coverage }: { icon: LucideIcon; label: string; value: number; detail: string; coverage?: Coverage }) {
  const state = coverage?.state ?? "unknown";
  return <div className={`shadow-signal ${state}`}><span><Icon /></span><div><small>{label}</small><strong>{value}</strong><em>{detail}</em></div><b>{titleCase(state)}</b></div>;
}

function ShadowApplicationRow({ asset, onClick }: { asset: Asset; onClick: () => void }) {
  const attributes = asset.attributes ?? {};
  const delegated = attributeNumber(asset, "delegated_grant_count");
  const application = attributeNumber(asset, "application_permission_count");
  const publisher = stringValue(attributes.verified_publisher) ?? stringValue(attributes.publisher_name) ?? "Not provided";
  return <button className="shadow-app-row" role="row" onClick={onClick}>
    <span className="resource-cell"><span className="asset-icon blue"><AppWindow /></span><span><strong>{asset.display_name ?? shortKey(asset.natural_key)}</strong><small>{stringValue(attributes.catalog_name) ?? "Catalog matched"} · {attributes.account_enabled === false ? "Disabled" : "Enabled"}</small></span></span>
    <span>{titleCase(stringValue(attributes.catalog_category) ?? "uncategorized")}</span>
    <span className="permission-summary"><strong>{delegated} delegated</strong><small>{application} application</small></span>
    <span className="publisher-cell">{publisher}</span>
    <span><span className={`governance-badge ${asset.governance_status}`}>{titleCase(asset.governance_status)}</span></span>
    <span>{formatTime(asset.last_seen_at)}</span><span><ChevronRight size={17} /></span>
  </button>;
}

function attributeNumber(asset: Asset, key: string): number {
  const value = asset.attributes?.[key];
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function directoryConnectionLabel(connectionId: string): string {
  const tenantId = connectionId.startsWith("entra:") ? connectionId.slice("entra:".length) : connectionId;
  return `Evidence source ${tenantId}`;
}

function RuntimeActivityPage({
  summary,
  activities,
  sessions,
  coverage,
  includeFixtures,
  navigation,
  onToggleFixtures,
  onOpenActivity,
  onOpenSession,
}: {
  summary: RuntimeActivitySummary;
  activities: RuntimeActivity[];
  sessions: RuntimeSessionSummary[];
  coverage: Coverage[];
  includeFixtures: boolean;
  navigation: FilterNavigation;
  onToggleFixtures: () => void;
  onOpenActivity: (id: string) => void;
  onOpenSession: (id: string) => void;
}) {
  const search = navigation.values.q ?? "";
  const category = navigation.values.category ?? "all";
  const outcome = navigation.values.outcome ?? "all";
  const filtered = useMemo(() => activities.filter((item) => {
    const haystack = `${item.title} ${item.activity_name} ${item.actor_name ?? ""} ${item.actor_uid ?? ""} ${item.provider}`.toLowerCase();
    return haystack.includes(search.toLowerCase()) &&
      (category === "all" || item.category === category) &&
      (outcome === "all" || item.outcome === outcome);
  }), [activities, category, outcome, search]);
  const activityPlanes = new Set([
    "runtime_activity",
    "bedrock_management_activity",
    "vertex_cloud_audit_activity",
    "azure_ai_management_activity",
    "entra_ai_signins",
    "entra_ai_directory_audits",
    "aws_agent_runtime_activity",
    "azure_foundry_agent_runtime_activity",
  ]);
  const assessed = coverage.some(
    (item) => activityPlanes.has(item.plane) && !item.connector_id.includes("demo"),
  );
  const metricValue = (value: number) => assessed ? value : "N/A";

  return <div className="page-stack runtime-page">
    <section className="page-intro"><div><span className="eyebrow">OBSERVED BEHAVIOR</span><h2>See how AI is actually used.</h2><p>Provider-neutral model, agent, tool, and AI application activity—kept separate from detections and issues.</p></div><div className="result-count"><strong>{assessed ? summary.last_24h : "N/A"}</strong><span>{assessed ? "observed in the last 24 hours" : "runtime activity coverage"}</span><small>{assessed ? `${summary.total} retained activity records` : "No non-fixture activity collection"}</small></div></section>
    <section className="runtime-metric-grid">
      <RuntimeMetric icon={Activity} tone="total" label="Total activity" value={metricValue(summary.total)} detail={assessed ? "immutable observations" : "not collected"} />
      <RuntimeMetric icon={Clock3} tone="recent" label="Last 24 hours" value={metricValue(summary.last_24h)} detail={assessed ? "recent observations" : "not collected"} />
      <RuntimeMetric icon={Waypoints} tone="providers" label="Providers" value={metricValue(summary.providers)} detail={assessed ? "active telemetry sources" : "not collected"} />
      <RuntimeMetric icon={CircleAlert} tone="failures" label="Failed activity" value={metricValue(summary.failures)} detail={assessed ? "outcomes, not findings" : "not collected"} />
    </section>
    {summary.fixture_total > 0 && <section className="runtime-fixture-callout">
      <div><CircleHelp size={20} /><span><strong>{summary.fixture_total} transparent demo {summary.fixture_total === 1 ? "record" : "records"} {includeFixtures ? "included" : "excluded"}</strong><small>Fixture observations are clearly marked and never counted as live unless you choose to include them.</small></span></div>
      <button onClick={onToggleFixtures}>{includeFixtures ? "Hide demo data" : "Include demo data"}</button>
    </section>}
    <section className="panel runtime-session-panel">
      <div className="panel-heading"><div><span className="eyebrow">AGENT EXECUTION GRAPH</span><h3>Agent sessions</h3><p>Ordered provider-native spans correlated to exact agents, models, tools, resources, and detections.</p></div><span className="result-count"><strong>{sessions.length}</strong><small>recent sessions</small></span></div>
      <div className="runtime-session-table" role="table" aria-label="Agent runtime sessions">
        <div className="runtime-session-table-head" role="row"><span>Agent session</span><span>Execution</span><span>Calls</span><span>Evidence</span><span>Started</span><span /></div>
        {sessions.map((session) => <button className="runtime-session-row" role="row" key={session.session_key} onClick={() => onOpenSession(session.session_key)}>
          <span className="runtime-title-cell"><span className="asset-icon violet"><Waypoints /></span><span><strong>{session.agent_names?.join(", ") || "Unresolved agent"}</strong><small>{titleCase(session.provider)} · {session.account_uid ?? "Account unavailable"} · {session.region ?? "Region unavailable"}</small></span></span>
          <span><span className={`outcome-badge ${session.outcome}`}>{titleCase(session.outcome)}</span><small>{session.trace_count} {session.trace_count === 1 ? "trace" : "traces"}</small></span>
          <span><strong>{session.tool_invocation_count}</strong><small>{session.model_invocation_count} model · {session.retrieval_count} retrieval</small></span>
          <span><strong>{session.correlated_entity_count}</strong><small>{session.detection_count} {session.detection_count === 1 ? "detection" : "detections"}</small></span>
          <span>{formatTime(session.started_at)}</span><span><ChevronRight size={17} /></span>
        </button>)}
        {sessions.length === 0 && <div className="empty-state"><Waypoints /><strong>No agent sessions observed yet</strong><span>Enable metadata-only agent observability and the matching AWS or Azure runtime activity scope, then collect evidence.</span></div>}
      </div>
    </section>
    <section className="panel runtime-panel">
      <div className="filterbar">
        <label className="search-field"><Search size={18} /><input value={search} onChange={(event) => navigation.set("q", event.target.value, "", "replace")} placeholder="Search activity, actor, or provider…" /></label>
        <label className="select-field"><Activity size={16} /><select value={category} onChange={(event) => navigation.set("category", event.target.value, "all")}><option value="all">All activity types</option>{Object.entries(ACTIVITY_META).map(([value, item]) => <option key={value} value={value}>{item.label}</option>)}</select></label>
        <label className="select-field"><ListFilter size={16} /><select value={outcome} onChange={(event) => navigation.set("outcome", event.target.value, "all")}><option value="all">All outcomes</option><option value="success">Success</option><option value="failure">Failure</option><option value="unknown">Unknown</option></select></label>
        {(search || category !== "all" || outcome !== "all") && <button className="clear-button" onClick={() => navigation.clear(["q", "category", "outcome"])}>Reset</button>}
      </div>
      <div className="runtime-table" role="table" aria-label="AI runtime activity">
        <div className="runtime-table-head" role="row"><span>Activity</span><span>Type</span><span>Outcome</span><span>Actor</span><span>Provider</span><span>Occurred</span><span /></div>
        {filtered.map((item) => <RuntimeActivityRow key={item.id} item={item} onClick={() => onOpenActivity(item.id)} />)}
        {filtered.length === 0 && <div className="empty-state"><Activity /><strong>{activities.length === 0 ? "No runtime activity has been imported" : "No activity matches these filters"}</strong><span>{activities.length === 0 ? "Collect a bounded activity window from a connected cloud provider." : "Reset the filters to see the full activity stream."}</span></div>}
      </div>
    </section>
    <p className="fixture-note"><ShieldCheck size={15} /> Runtime activity is an observation, not a detection or issue. Denali makes no risk claim until a separate rule evaluates the evidence.</p>
  </div>;
}

function RuntimeMetric({ icon: Icon, tone, label, value, detail }: { icon: LucideIcon; tone: string; label: string; value: number | string; detail: string }) {
  return <div className={`runtime-metric ${tone}`}><span><Icon /></span><div><small>{label}</small><strong>{value}</strong><em>{detail}</em></div></div>;
}

function RuntimeActivityRow({ item, onClick }: { item: RuntimeActivity; onClick: () => void }) {
  const activity = ACTIVITY_META[item.category];
  const Icon = activity.icon;
  return <button className="runtime-table-row" role="row" onClick={onClick}>
    <span className="runtime-title-cell"><span className={`asset-icon ${activity.color}`}><Icon /></span><span><strong>{item.title}</strong><small>{item.activity_name} · {item.entity_count} {item.entity_count === 1 ? "entity" : "entities"}</small></span></span>
    <span>{activity.label}</span>
    <span><span className={`outcome-badge ${item.outcome}`}>{titleCase(item.outcome)}</span></span>
    <span className="runtime-actor"><strong>{item.actor_name ?? shortKey(item.actor_uid ?? "Unknown actor")}</strong><small>{item.actor_asset_id ? "Inventory correlated" : "Reference only"}</small></span>
    <span>{titleCase(item.provider)}</span>
    <span>{formatTime(item.occurred_at)}</span><span><ChevronRight size={17} /></span>
  </button>;
}

function RuntimeSessionDrawer({
  sessionKey,
  onClose,
  onOpenActivity,
}: {
  sessionKey: string;
  onClose: () => void;
  onOpenActivity: (id: string) => void;
}) {
  const [detail, setDetail] = useState<RuntimeSessionDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  useEffect(() => {
    setDetail(null);
    setError(null);
    setExportError(null);
    api.runtimeSession(sessionKey).then(setDetail).catch((cause) =>
      setError(cause instanceof Error ? cause.message : "Unable to load agent session"));
  }, [sessionKey]);

  const exportEvidence = async () => {
    setExporting(true);
    setExportError(null);
    try {
      const blob = await api.runtimeSessionExport(sessionKey);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `denali-agent-session-${sessionKey.slice(0, 12)}.json`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (cause) {
      setExportError(cause instanceof Error ? cause.message : "Unable to export session evidence");
    } finally {
      setExporting(false);
    }
  };

  return <div className="drawer-layer"><button className="drawer-scrim" onClick={onClose} aria-label="Close agent session" /><aside className="resource-drawer runtime-session-drawer" aria-label="Agent session investigation">
    {!detail && !error ? <LoadingState compact /> : error ? <ErrorState message={error} subject="agent session" /> : detail && <>
      <div className="drawer-header runtime-drawer-header"><button className="drawer-close" onClick={onClose}><X /></button><span className="asset-icon large violet"><Waypoints /></span><div><span>{titleCase(detail.provider)} AGENT SESSION</span><h2>{detail.agent_names?.join(", ") || "Unresolved agent"}</h2><p>{detail.account_uid ?? "Account unavailable"} · {detail.region ?? "unknown region"}</p></div><span className={`outcome-badge ${detail.outcome}`}>{titleCase(detail.outcome)}</span></div>
      <div className="finding-summary-strip"><span><strong>{detail.activity_count}</strong> spans</span><span><strong>{detail.tool_invocation_count}</strong> tool calls</span><span><strong>{detail.correlated_entity_count}</strong> correlated entities</span><span><strong>{detail.detection_count}</strong> detections</span></div>
      <div className="drawer-content"><div className="detail-stack">
        <div className="evidence-principle"><ShieldCheck /><div><strong>Metadata-only by design</strong><p>Prompts, responses, retrieved documents, tool arguments, and tool results are not collected. Investigation links preserve exact provider evidence and span order.</p></div><button className="secondary-action" disabled={exporting} onClick={exportEvidence}>{exporting ? <RefreshCw className="spin" /> : <Download />}{exporting ? "Exporting…" : "Export evidence"}</button></div>
        {exportError && <p className="fixture-note"><CircleAlert size={15} /> {exportError}</p>}
        {detail.detections.length > 0 && <DetailSection title="Session detections"><div className="session-detection-list">{detail.detections.map((detection) => <div key={detection.id}><span className={`severity-badge ${detection.severity}`}>{titleCase(detection.severity)}</span><span><strong>{detection.title}</strong><small>{detection.rule_uid}</small></span></div>)}</div></DetailSection>}
        <DetailSection title="Ordered execution timeline"><div className="session-timeline">{detail.activities.map((activity, index) => {
          const item = ACTIVITY_META[activity.category];
          const Icon = item.icon;
          const linked = activity.entities.filter((entity) => entity.asset_id).length;
          return <button key={activity.id} onClick={() => onOpenActivity(activity.id)}><span className={`timeline-node ${activity.outcome}`}><Icon /></span><span><small>{index + 1} · {formatTime(activity.occurred_at)}</small><strong>{activity.title}</strong><em>{item.label} · {linked}/{activity.entities.length} entities correlated{activity.duration_ms !== null ? ` · ${Math.round(activity.duration_ms)} ms` : ""}</em><code>{activity.span_uid ?? activity.source_uid}{activity.parent_span_uid ? ` ← ${activity.parent_span_uid}` : ""}</code></span><ChevronRight /></button>;
        })}</div></DetailSection>
        <DetailSection title="Session properties"><div className="property-grid"><Property label="Provider" value={titleCase(detail.provider)} /><Property label="Connection" value={detail.connection_id} mono /><Property label="Session" value={detail.session_uid ?? "Provider session unavailable"} mono /><Property label="Started" value={formatTime(detail.started_at)} /><Property label="Completed" value={formatTime(detail.completed_at)} /><Property label="Telemetry" value={detail.activities[0]?.telemetry_convention ?? "Provider native"} /><Property label="Content policy" value={detail.metadata_only ? "Metadata only" : "Mixed"} /><Property label="Session key" value={detail.session_key} mono /></div></DetailSection>
        {detail.truncated && <p className="fixture-note"><CircleAlert size={15} /> Timeline reached the bounded 2,000-event investigation limit.</p>}
      </div></div>
    </>}
  </aside></div>;
}

function RuntimeActivityDrawer({ activityId, tab, onTab, onClose, onOpenAsset }: { activityId: string; tab: "overview" | "evidence"; onTab: (tab: string) => void; onClose: () => void; onOpenAsset: (id: string) => void }) {
  const [detail, setDetail] = useState<RuntimeActivityDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setDetail(null); setError(null);
    api.activityDetail(activityId).then(setDetail).catch((cause) => setError(cause instanceof Error ? cause.message : "Unable to load runtime activity"));
  }, [activityId]);

  const activity = detail ? ACTIVITY_META[detail.category] : null;
  const Icon = activity?.icon ?? Activity;
  const correlated = detail?.entities.filter((entity) => entity.asset_id !== null).length ?? 0;
  return <div className="drawer-layer"><button className="drawer-scrim" onClick={onClose} aria-label="Close runtime activity detail" /><aside className="resource-drawer runtime-drawer" aria-label="Runtime activity detail">
    {!detail && !error ? <LoadingState compact /> : error ? <ErrorState message={error} subject="runtime activity" /> : detail && activity && <>
      <div className="drawer-header runtime-drawer-header"><button className="drawer-close" onClick={onClose}><X /></button><span className={`asset-icon large ${activity.color}`}><Icon /></span><div><span>{activity.label}</span><h2>{detail.title}</h2><p>{detail.provider} · {detail.source_uid}</p></div><span className={`outcome-badge ${detail.outcome}`}>{titleCase(detail.outcome)}</span></div>
      <div className="finding-summary-strip"><span><strong>{formatTime(detail.occurred_at)}</strong></span><span><strong>{detail.entities.length}</strong> observed entities</span><span><strong>{correlated}</strong> inventory correlated</span><span>{titleCase(detail.provider)}</span></div>
      <div className="drawer-tabs">{(["overview", "evidence"] as const).map((item) => <button key={item} className={tab === item ? "active" : ""} onClick={() => onTab(item)}>{titleCase(item)}{item === "overview" && <small>{detail.entities.length}</small>}</button>)}</div>
      <div className="drawer-content">{tab === "overview" ? <RuntimeActivityOverview detail={detail} onOpenAsset={onOpenAsset} /> : <RuntimeActivityEvidence detail={detail} />}</div>
    </>}
  </aside></div>;
}

function RuntimeActivityOverview({ detail, onOpenAsset }: { detail: RuntimeActivityDetail; onOpenAsset: (id: string) => void }) {
  return <div className="detail-stack">
    <div className="runtime-observation"><span>WHAT DENALI OBSERVED</span><p>{detail.title}</p><small>This record reports source activity and outcome only. It is not a security verdict.</small></div>
    <DetailSection title="Observed entities"><div className="runtime-entity-list">{detail.entities.map((entity) => {
      const content = <><span className={`asset-icon ${entity.asset_id ? "green" : "slate"}`}>{entity.asset_id ? <Link2 /> : <CircleHelp />}</span><span><strong>{entity.asset_display_name ?? entity.display_name ?? shortKey(entity.external_uid)}</strong><small>{titleCase(entity.role)} · {entity.asset_id ? `${titleCase(entity.correlation)} · ${Math.round(entity.confidence * 100)}%` : "Reference only · no inventory link"}</small><code>{entity.external_uid}</code></span><em>{entity.asset_id ? "Inventory correlated" : "Unresolved"}</em>{entity.asset_id && <ChevronRight />}</>;
      return entity.asset_id ? <button key={`${entity.position}-${entity.external_uid}`} onClick={() => onOpenAsset(entity.asset_id!)}>{content}</button> : <div key={`${entity.position}-${entity.external_uid}`}>{content}</div>;
    })}</div></DetailSection>
    <DetailSection title="Activity properties"><div className="property-grid"><Property label="Activity" value={detail.activity_name} /><Property label="Outcome" value={titleCase(detail.outcome)} /><Property label="Provider" value={titleCase(detail.provider)} /><Property label="Region" value={detail.region ?? "Not provided"} /><Property label="Account" value={detail.account_uid ?? "Not provided"} mono /><Property label="Scope" value={detail.scope_key} mono /><Property label="Session" value={detail.session_uid ?? "Not provided"} mono /><Property label="Trace" value={detail.trace_uid ?? "Not provided"} mono /></div></DetailSection>
  </div>;
}

function RuntimeActivityEvidence({ detail }: { detail: RuntimeActivityDetail }) {
  return <div className="detail-stack"><div className="evidence-principle"><ShieldCheck /><div><strong>Source evidence remains bounded and intact</strong><p>The adapter retains a locator and selected source fields. Runtime references never create inventory assets.</p></div></div><DetailSection title="Evidence"><div className="evidence-card"><Property label="Source type" value={detail.evidence.source_type} /><Property label="Observed at" value={formatTime(detail.evidence.observed_at)} /><Property label="Locator" value={detail.evidence.locator} mono /><Property label="Source UID" value={detail.source_uid} mono /><details open><summary>Normalized evidence payload</summary><pre>{JSON.stringify(detail.evidence.payload, null, 2)}</pre></details></div></DetailSection>{Object.keys(detail.attributes).length > 0 && <DetailSection title="Source metadata"><div className="attribute-list">{Object.entries(detail.attributes).map(([key, value]) => <div key={key}><span>{titleCase(key)}</span><strong>{typeof value === "object" ? JSON.stringify(value) : String(value)}</strong></div>)}</div></DetailSection>}</div>;
}

function RuntimeDetectionsPage({
  summary,
  detections,
  evaluations,
  coverage,
  navigation,
  onOpenDetection,
}: {
  summary: RuntimeDetectionSummary;
  detections: RuntimeDetection[];
  evaluations: RuntimeDetectionEvaluation[];
  coverage: Coverage[];
  navigation: FilterNavigation;
  onOpenDetection: (id: string) => void;
}) {
  const search = navigation.values.q ?? "";
  const severity = navigation.values.severity ?? "all";
  const state = navigation.values.state ?? "open";
  const filtered = useMemo(() => detections.filter((item) => {
    const actor = stringValue(item.attributes.actor_display_name) ?? stringValue(item.attributes.actor_uid) ?? "";
    const haystack = `${item.title} ${item.rule_uid} ${item.description} ${actor}`.toLowerCase();
    return haystack.includes(search.toLowerCase()) &&
      (severity === "all" || item.severity === severity) &&
      (state === "all" || item.state === state);
  }), [detections, search, severity, state]);
  const applicableEvaluations = useMemo(
    () => applicableDetectionEvaluations(evaluations, detections, coverage),
    [coverage, detections, evaluations],
  );
  const complete = applicableEvaluations.filter((item) => item.state === "complete").length;
  const evaluated = applicableEvaluations.length > 0;

  return <div className="page-stack detections-page">
    <section className="page-intro"><div><span className="eyebrow">EVALUATED BEHAVIOR</span><h2>Investigate behavior that crossed an explicit threshold.</h2><p>Evidence-led detections derived from immutable runtime observations. A detection is a reviewable conclusion, not a confirmed incident.</p></div><div className="result-count"><strong>{evaluated ? summary.by_state.open ?? 0 : "N/A"}</strong><span>{evaluated ? "open runtime detections" : "detection applicability"}</span><small>{applicableEvaluations.length} applicable rules evaluated</small></div></section>
    <section className="runtime-metric-grid">
      <RuntimeMetric icon={Gauge} tone="total" label="Open detections" value={evaluated ? summary.by_state.open ?? 0 : "N/A"} detail={evaluated ? "evaluated conclusions" : "no applicable evaluation"} />
      <RuntimeMetric icon={CircleAlert} tone="failures" label="High severity" value={evaluated ? summary.open_by_severity.high ?? 0 : "N/A"} detail={evaluated ? "open detections" : "not evaluated"} />
      <RuntimeMetric icon={Activity} tone="recent" label="Medium severity" value={evaluated ? summary.open_by_severity.medium ?? 0 : "N/A"} detail={evaluated ? "open detections" : "not evaluated"} />
      <RuntimeMetric icon={ShieldCheck} tone="providers" label="Applicable rule coverage" value={applicableEvaluations.length === 0 ? "N/A" : complete} detail={applicableEvaluations.length === 0 ? "No rules apply to collected sources" : `of ${applicableEvaluations.length} rule evaluations complete`} />
    </section>
    <section className="detection-coverage-grid" aria-label="Detection rule coverage">
      {applicableEvaluations.map((item) => <div className={`detection-coverage-card ${item.state}`} key={item.rule_uid}><span className="detection-coverage-icon">{item.state === "complete" ? <CircleCheck /> : <CircleAlert />}</span><div><strong>{detectionRuleName(item.rule_uid)}</strong><small>{item.rule_uid}</small><p>{item.detail ?? `${item.confirmed_detections} confirmed; ${item.incomplete_candidates} incomplete candidates.`}</p></div><span className="detection-coverage-state">{titleCase(item.state)}</span></div>)}
      {applicableEvaluations.length === 0 && <div className="lineage-trust-banner detection-applicability-empty"><CircleHelp /><div><strong>No runtime detection rules apply to the collected sources</strong><p>Connect a supported activity source to evaluate its bounded behavior rules. This is an applicability boundary, not evidence that runtime risk is absent.</p></div><span>NOT APPLICABLE</span></div>}
    </section>
    <section className="panel detections-panel">
      <div className="filterbar">
        <label className="search-field"><Search size={18} /><input value={search} onChange={(event) => navigation.set("q", event.target.value, "", "replace")} placeholder="Search detection, actor, or rule…" /></label>
        <label className="select-field"><CircleAlert size={16} /><select value={severity} onChange={(event) => navigation.set("severity", event.target.value, "all")}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>
        <label className="select-field"><ListFilter size={16} /><select value={state} onChange={(event) => navigation.set("state", event.target.value, "open")}><option value="all">All states</option><option value="open">Open</option><option value="resolved">Resolved</option><option value="unknown">Unknown</option></select></label>
        {(search || severity !== "all" || state !== "open") && <button className="clear-button" onClick={() => navigation.clear(["q", "severity", "state"])}>Reset</button>}
      </div>
      <div className="detections-table" role="table" aria-label="AI runtime detections">
        <div className="detections-table-head" role="row"><span>Detection</span><span>Severity</span><span>State</span><span>Evidence</span><span>Actor</span><span>Last seen</span><span /></div>
        {filtered.map((item) => <RuntimeDetectionRow key={item.id} item={item} onClick={() => onOpenDetection(item.id)} />)}
        {filtered.length === 0 && <div className="empty-state"><Gauge /><strong>{detections.length === 0 ? "No runtime behavior has crossed a detection threshold" : "No detections match these filters"}</strong><span>{detections.length === 0 ? "Review rule coverage before interpreting this as no risk." : "Reset the filters to see all evaluated detections."}</span></div>}
      </div>
    </section>
    <p className="fixture-note"><ShieldCheck size={15} /> Detections cite source activity and exact inventory assertions. They do not promote an observation into a confirmed incident.</p>
  </div>;
}

function RuntimeDetectionRow({ item, onClick }: { item: RuntimeDetection; onClick: () => void }) {
  const actor = stringValue(item.attributes.actor_display_name) ?? stringValue(item.attributes.actor_uid) ?? "Not provided";
  return <button className="detections-table-row" role="row" onClick={onClick}>
    <span className="detection-title-cell"><span className="asset-icon coral"><Gauge /></span><span><strong>{item.title}</strong><small>{item.rule_uid}</small></span></span>
    <span><span className={`severity-badge ${item.severity}`}>{titleCase(item.severity)}</span></span>
    <span><span className={`finding-state ${item.state}`}>{titleCase(item.state)}</span></span>
    <span className="detection-evidence-count"><strong>{item.activity_count}</strong> activities<small>{item.asset_count} exact assets</small></span>
    <span className="detection-actor"><strong>{actor}</strong><small>{Math.round(item.confidence * 100)}% evidence confidence</small></span>
    <span>{formatTime(item.last_seen_at)}</span><span><ChevronRight size={17} /></span>
  </button>;
}

function InvestigationsPage({ navigation, refreshVersion, onOpenInvestigation }: { navigation: FilterNavigation; refreshVersion: number; onOpenInvestigation: (id: string) => void }) {
  const [summary, setSummary] = useState<RuntimeInvestigationSummary | null>(null);
  const [investigations, setInvestigations] = useState<RuntimeInvestigation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    setError(null);
    try {
      const [summaryResult, caseResult] = await Promise.all([
        api.investigationSummary(),
        api.investigations({ limit: 500 }),
      ]);
      setSummary(summaryResult);
      setInvestigations(caseResult.items);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load investigation casework");
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => { void load(); }, [load, refreshVersion]);

  const search = navigation.values.q ?? "";
  const status = (navigation.values.status ?? "all") as InvestigationStatus | "all";
  const priority = (navigation.values.priority ?? "all") as InvestigationPriority | "all";
  const ownership = (navigation.values.ownership ?? "all") as "all" | "assigned" | "unassigned";
  const filtered = useMemo(() => filterInvestigations(investigations, {
    query: search, status, priority, ownership,
  }), [investigations, ownership, priority, search, status]);

  if (loading && !summary) return <LoadingState />;
  if (error && !summary) return <ErrorState message={error} onRetry={load} subject="investigation casework" />;
  const metrics = summary ?? { total: 0, by_status: {}, active_by_priority: {}, unassigned_active: 0 };
  const urgent = (metrics.active_by_priority.critical ?? 0) + (metrics.active_by_priority.high ?? 0);

  return <div className="page-stack casework-page">
    <section className="page-intro"><div><span className="eyebrow">ANALYST CASEWORK</span><h2>Move evidence-backed detections through accountable investigation.</h2><p>Cases preserve ownership, triage state, linked detections, and immutable history. They do not change a detection or declare an incident.</p></div><div className="result-count"><strong>{metrics.total}</strong><span>retained cases</span><small>{metrics.by_status.in_progress ?? 0} actively investigated</small></div></section>
    <section className="runtime-metric-grid">
      <RuntimeMetric icon={ClipboardList} tone="total" label="Active cases" value={metrics.total - (metrics.by_status.closed ?? 0)} detail={`${metrics.by_status.closed ?? 0} closed`} />
      <RuntimeMetric icon={CircleAlert} tone="failures" label="Critical or high" value={urgent} detail="active triage priority" />
      <RuntimeMetric icon={UserCheck} tone="providers" label="Assigned" value={Math.max(0, metrics.total - (metrics.by_status.closed ?? 0) - metrics.unassigned_active)} detail="active analyst ownership" />
      <RuntimeMetric icon={Clock3} tone="recent" label="Unassigned" value={metrics.unassigned_active} detail="active cases awaiting ownership" />
    </section>
    <section className="panel casework-panel">
      <div className="filterbar">
        <label className="search-field"><Search size={18} /><input value={search} onChange={(event) => navigation.set("q", event.target.value, "", "replace")} placeholder="Search case, detection, or rule…" /></label>
        <label className="select-field"><ListFilter size={16} /><select value={status} onChange={(event) => navigation.set("status", event.target.value, "all")}><option value="all">All statuses</option><option value="open">Open</option><option value="in_progress">In progress</option><option value="monitoring">Monitoring</option><option value="closed">Closed</option></select></label>
        <label className="select-field"><CircleAlert size={16} /><select value={priority} onChange={(event) => navigation.set("priority", event.target.value, "all")}><option value="all">All priorities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>
        <label className="select-field"><UserCheck size={16} /><select value={ownership} onChange={(event) => navigation.set("ownership", event.target.value, "all")}><option value="all">Any ownership</option><option value="assigned">Assigned</option><option value="unassigned">Unassigned</option></select></label>
        {(search || status !== "all" || priority !== "all" || ownership !== "all") && <button className="clear-button" onClick={() => navigation.clear(["q", "status", "priority", "ownership"])}>Reset</button>}
      </div>
      {error && <p className="casework-inline-error"><CircleAlert /> {error}</p>}
      <div className="casework-table" role="table" aria-label="AI security investigation cases">
        <div className="casework-table-head" role="row"><span>Case</span><span>Priority</span><span>Status</span><span>Owner</span><span>Evidence</span><span>Updated</span><span /></div>
        {filtered.map((item) => <InvestigationRow key={item.id} item={item} onClick={() => onOpenInvestigation(item.id)} />)}
        {filtered.length === 0 && <div className="empty-state"><ClipboardList /><strong>{investigations.length === 0 ? "No investigation cases have been opened" : "No cases match these filters"}</strong><span>{investigations.length === 0 ? "Open a runtime detection and start casework from its Investigation tab." : "Reset the filters to see the full case queue."}</span></div>}
      </div>
    </section>
    <p className="fixture-note"><ShieldCheck size={15} /> Case state, evidence conclusions, incident declaration, and provider response remain separate control planes.</p>
  </div>;
}

function InvestigationRow({ item, onClick }: { item: RuntimeInvestigation; onClick: () => void }) {
  return <button className="casework-table-row" role="row" onClick={onClick}>
    <span className="casework-title-cell"><span className="asset-icon teal"><ClipboardList /></span><span><strong>{item.title}</strong><small>{item.primary_detection_title}</small><code>{item.primary_detection_rule_uid}</code></span></span>
    <span><span className={`severity-badge ${item.priority}`}>{titleCase(item.priority)}</span></span>
    <span><span className={`finding-state ${item.status}`}>{titleCase(item.status)}</span></span>
    <span className="casework-owner"><strong>{item.owner_user_id ? "Assigned" : "Unassigned"}</strong><small>{item.owner_user_id ? "Analyst owned" : "Needs owner"}</small></span>
    <span className="casework-evidence-count"><strong>{item.detection_count}</strong> {item.detection_count === 1 ? "detection" : "detections"}<small>{item.event_count} audit events</small></span>
    <span>{formatTime(item.updated_at)}</span><span><ChevronRight size={17} /></span>
  </button>;
}

function InvestigationDrawer({ investigationId, detections, tab, onTab, onClose, onOpenDetection, onChanged, canWrite }: { investigationId: string; detections: RuntimeDetection[]; tab: InvestigationDetailTab; onTab: (tab: string) => void; onClose: () => void; onOpenDetection: (id: string) => void; onChanged: () => void; canWrite: boolean }) {
  const [detail, setDetail] = useState<RuntimeInvestigationDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loadDetail = useCallback(() => {
    setDetail(null); setError(null);
    api.investigation(investigationId).then(setDetail).catch((cause) => setError(cause instanceof Error ? cause.message : "Unable to load investigation case"));
  }, [investigationId]);
  useEffect(() => { loadDetail(); }, [loadDetail]);
  const acceptUpdate = useCallback((updated: RuntimeInvestigationDetail) => {
    setDetail(updated);
    onChanged();
  }, [onChanged]);

  return <div className="drawer-layer"><button className="drawer-scrim" onClick={onClose} aria-label="Close investigation case" /><aside className="resource-drawer casework-drawer" aria-label="Investigation case detail">
    {!detail && !error ? <LoadingState compact /> : error ? <ErrorState message={error} subject="investigation case" /> : detail && <>
      <div className="drawer-header casework-drawer-header"><button className="drawer-close" onClick={onClose}><X /></button><span className="asset-icon large teal"><ClipboardList /></span><div><span>INVESTIGATION CASE</span><h2>{detail.title}</h2><p>Version {detail.version} · opened {formatTime(detail.created_at)}</p></div><span className={`severity-badge ${detail.priority}`}>{titleCase(detail.priority)}</span></div>
      <div className="finding-summary-strip"><span className={`finding-state ${detail.status}`}>{titleCase(detail.status)}</span><span><strong>{detail.owner_user_id ? "Assigned" : "Unassigned"}</strong> ownership</span><span><strong>{detail.detection_count}</strong> linked detections</span><span><strong>{detail.events.length}</strong> retained events</span><span>Updated <strong>{formatTime(detail.updated_at)}</strong></span></div>
      <div className="drawer-tabs">{(["overview", "detections", "history"] as const).map((item) => <button key={item} className={tab === item ? "active" : ""} onClick={() => onTab(item)}>{titleCase(item)}{item === "detections" && <small>{detail.detection_count}</small>}{item === "history" && <small>{detail.events.length}</small>}</button>)}</div>
      <div className="drawer-content">{tab === "overview" ? <InvestigationOverview detail={detail} canWrite={canWrite} onUpdated={acceptUpdate} /> : tab === "detections" ? <InvestigationDetections detail={detail} detections={detections} canWrite={canWrite} onUpdated={acceptUpdate} onOpenDetection={onOpenDetection} /> : <InvestigationHistory detail={detail} />}</div>
    </>}
  </aside></div>;
}

function InvestigationOverview({ detail, canWrite, onUpdated }: { detail: RuntimeInvestigationDetail; canWrite: boolean; onUpdated: (detail: RuntimeInvestigationDetail) => void }) {
  const [title, setTitle] = useState(detail.title);
  const [summary, setSummary] = useState(detail.summary);
  const [status, setStatus] = useState<InvestigationStatus>(detail.status);
  const [priority, setPriority] = useState<InvestigationPriority>(detail.priority);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setTitle(detail.title); setSummary(detail.summary); setStatus(detail.status); setPriority(detail.priority);
  }, [detail.id, detail.priority, detail.status, detail.summary, detail.title, detail.version]);
  const dirty = title.trim() !== detail.title || summary.trim() !== detail.summary || status !== detail.status || priority !== detail.priority;

  async function reconcileConflict(cause: unknown, fallback: string) {
    if (cause instanceof ApiError && cause.status === 409) {
      const current = await api.investigation(detail.id);
      onUpdated(current);
      setError("Another analyst changed this case. The latest version has been loaded; review it before saving again.");
      return;
    }
    setError(cause instanceof Error ? cause.message : fallback);
  }

  async function save() {
    if (!dirty || !title.trim()) return;
    setBusy(true); setError(null);
    try {
      const updated = await api.updateInvestigation(detail.id, {
        expected_version: detail.version,
        title: title.trim(), summary: summary.trim(), status, priority,
      });
      onUpdated(updated);
    } catch (cause) {
      await reconcileConflict(cause, "Unable to update investigation case");
    } finally { setBusy(false); }
  }

  async function changeOwner(assignToSelf: boolean) {
    setBusy(true); setError(null);
    try {
      onUpdated(await api.updateInvestigation(detail.id, {
        expected_version: detail.version, assign_to_self: assignToSelf,
      }));
    } catch (cause) {
      await reconcileConflict(cause, "Unable to change investigation owner");
    } finally { setBusy(false); }
  }

  return <div className="detail-stack casework-overview">
    <div className="casework-control-boundary"><ShieldCheck /><span><strong>Casework records analyst decisions without rewriting evidence</strong><p>Closing this case does not resolve its detection. Response authorization and provider execution remain separate.</p></span></div>
    {!canWrite && <div className="casework-readonly"><CircleHelp /> Organization members can review cases; only administrators can change casework.</div>}
    <DetailSection title="Triage and ownership"><div className="casework-triage-grid">
      <label><span>Status</span><select disabled={!canWrite || busy} value={status} onChange={(event) => setStatus(event.target.value as InvestigationStatus)}><option value="open">Open</option><option value="in_progress">In progress</option><option value="monitoring">Monitoring</option><option value="closed">Closed</option></select></label>
      <label><span>Priority</span><select disabled={!canWrite || busy} value={priority} onChange={(event) => setPriority(event.target.value as InvestigationPriority)}><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>
      <div className="casework-assignment"><span>Ownership</span><strong>{detail.owner_user_id ? "Assigned to an analyst" : "Unassigned"}</strong>{canWrite && <button disabled={busy} className="secondary-action" onClick={() => changeOwner(!detail.owner_user_id)}>{detail.owner_user_id ? "Return to queue" : "Assign to me"}</button>}</div>
    </div></DetailSection>
    <DetailSection title="Case record"><div className="casework-edit-form"><label><span>Title</span><input disabled={!canWrite || busy} value={title} maxLength={180} onChange={(event) => setTitle(event.target.value)} /></label><label><span>Summary</span><textarea disabled={!canWrite || busy} value={summary} maxLength={4000} onChange={(event) => setSummary(event.target.value)} placeholder="Record the bounded investigation objective and current interpretation…" /></label>{canWrite && <div className="casework-form-actions"><small>{summary.length}/4000</small><button className="primary-action" disabled={busy || !dirty || !title.trim()} onClick={save}>{busy ? <RefreshCw className="spin" /> : <Check />}{busy ? "Saving…" : "Save case"}</button></div>}</div></DetailSection>
    {error && <p className="casework-inline-error"><CircleAlert /> {error}</p>}
    <DetailSection title="Primary detection"><button className="casework-primary-detection" disabled><span className={`severity-badge ${detail.primary_detection.severity}`}>{titleCase(detail.primary_detection.severity)}</span><span><strong>{detail.primary_detection.title}</strong><small>{detail.primary_detection.rule_uid} · {Math.round(detail.primary_detection.confidence * 100)}% confidence</small></span></button></DetailSection>
  </div>;
}

function InvestigationDetections({ detail, detections, canWrite, onUpdated, onOpenDetection }: { detail: RuntimeInvestigationDetail; detections: RuntimeDetection[]; canWrite: boolean; onUpdated: (detail: RuntimeInvestigationDetail) => void; onOpenDetection: (id: string) => void }) {
  const candidates = useMemo(() => availableSupportingDetections(detections, detail), [detail, detections]);
  const [selected, setSelected] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function linkDetection() {
    if (!selected) return;
    setBusy(true); setError(null);
    try {
      onUpdated(await api.linkInvestigationDetection(detail.id, selected, detail.version));
      setSelected("");
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 409) {
        onUpdated(await api.investigation(detail.id));
        setError("The case changed before this detection was linked. The latest version is loaded; try again.");
      } else setError(cause instanceof Error ? cause.message : "Unable to link supporting detection");
    } finally { setBusy(false); }
  }

  const linked = [detail.primary_detection, ...detail.supporting_detections];
  return <div className="detail-stack">
    <div className="evidence-principle"><Link2 /><div><strong>{linked.length} exact detection {linked.length === 1 ? "record" : "records"}</strong><p>Linkage groups related conclusions for analysis. It does not merge their evidence or change their individual states.</p></div></div>
    {canWrite && <div className="casework-link-form"><label><span>Add supporting detection</span><select value={selected} disabled={busy || candidates.length === 0} onChange={(event) => setSelected(event.target.value)}><option value="">{candidates.length ? "Select an evaluated detection" : "No additional detections available"}</option>{candidates.map((item) => <option key={item.id} value={item.id}>{titleCase(item.severity)} · {item.title}</option>)}</select></label><button className="primary-action" disabled={busy || !selected} onClick={linkDetection}>{busy ? <RefreshCw className="spin" /> : <Plus />}{busy ? "Linking…" : "Link detection"}</button></div>}
    {error && <p className="casework-inline-error"><CircleAlert /> {error}</p>}
    <DetailSection title="Detection evidence set"><div className="casework-detection-list">{linked.map((item) => <button key={item.id} onClick={() => onOpenDetection(item.id)}><span className={`severity-badge ${item.severity}`}>{titleCase(item.severity)}</span><span><small>{titleCase(item.role)} detection · {titleCase(item.state)}</small><strong>{item.title}</strong><code>{item.rule_uid}</code></span><span><em>{Math.round(item.confidence * 100)}%</em><small>confidence</small></span><ChevronRight /></button>)}</div></DetailSection>
  </div>;
}

function InvestigationHistory({ detail }: { detail: RuntimeInvestigationDetail }) {
  return <div className="detail-stack">
    <div className="evidence-principle"><History /><div><strong>Append-only analyst history</strong><p>Events record state transitions and linkage without copying analyst free text into the audit trail.</p></div></div>
    {detail.events_truncated && <p className="casework-inline-error"><CircleAlert /> Only the 200 most recent events are retained in this view.</p>}
    <DetailSection title="Case chronology"><div className="casework-history">{detail.events.map((event) => {
      const presentation = investigationEventPresentation(event);
      return <div key={event.id}><span className="investigation-timeline-icon response"><History /></span><span><small>{formatTime(event.created_at)} · workspace analyst</small><strong>{presentation.title}</strong><p>{presentation.detail}</p></span><em>event {event.id}</em></div>;
    })}</div></DetailSection>
  </div>;
}

function DetectionCaseworkControl({ detection, canWrite, onOpenInvestigation }: { detection: RuntimeDetectionDetail; canWrite: boolean; onOpenInvestigation: (id: string) => void }) {
  const [investigation, setInvestigation] = useState<RuntimeInvestigation | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      const result = await api.investigations({ primaryDetectionId: detection.id, limit: 1 });
      setInvestigation(activeInvestigationForDetection(result.items, detection.id));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load linked casework");
    } finally { setLoading(false); }
  }, [detection.id]);
  useEffect(() => { void load(); }, [load]);

  async function createCase() {
    setBusy(true); setError(null);
    try {
      const created = await api.createInvestigation({ detection_id: detection.id, assign_to_self: true });
      onOpenInvestigation(created.id);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 409) await load();
      setError(cause instanceof Error ? cause.message : "Unable to open investigation case");
    } finally { setBusy(false); }
  }

  return <div className="detection-casework-control"><span className="investigation-hero-icon"><ClipboardList /></span><div><span>PERSISTENT CASEWORK</span><strong>{loading ? "Checking case state…" : investigation ? "Active investigation case" : "No active case"}</strong><p>{investigation ? `${titleCase(investigation.status)} · ${titleCase(investigation.priority)} priority · ${investigation.owner_user_id ? "assigned" : "unassigned"}` : "Open a durable case when this detection requires ownership, triage, and an auditable analyst history."}</p>{error && <small>{error}</small>}</div>{investigation ? <button className="secondary-action investigation-export" onClick={() => onOpenInvestigation(investigation.id)}><ClipboardList />Open case</button> : canWrite ? <button className="secondary-action investigation-export" disabled={loading || busy} onClick={createCase}>{busy ? <RefreshCw className="spin" /> : <Plus />}{busy ? "Opening…" : "Open case"}</button> : <em>Admin required</em>}</div>;
}

function RuntimeDetectionDrawer({ detectionId, evaluations, tab, onTab, onClose, onOpenActivity, onOpenAsset, onOpenInvestigation, canWrite }: { detectionId: string; evaluations: RuntimeDetectionEvaluation[]; tab: DetectionDetailTab; onTab: (tab: string) => void; onClose: () => void; onOpenActivity: (id: string) => void; onOpenAsset: (id: string) => void; onOpenInvestigation: (id: string) => void; canWrite: boolean }) {
  const [detail, setDetail] = useState<RuntimeDetectionDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loadDetail = useCallback(() => {
    setDetail(null); setError(null);
    api.detection(detectionId).then(setDetail).catch((cause) => setError(cause instanceof Error ? cause.message : "Unable to load runtime detection"));
  }, [detectionId]);
  useEffect(() => { loadDetail(); }, [loadDetail]);
  return <div className="drawer-layer"><button className="drawer-scrim" onClick={onClose} aria-label="Close runtime detection detail" /><aside className="resource-drawer detection-drawer" aria-label="Runtime detection detail">
    {!detail && !error ? <LoadingState compact /> : error ? <ErrorState message={error} subject="runtime detection" /> : detail && <>
      <div className="drawer-header detection-drawer-header"><button className="drawer-close" onClick={onClose}><X /></button><span className="asset-icon large coral"><Gauge /></span><div><span>BEHAVIOR DETECTION</span><h2>{detail.title}</h2><p>{detail.rule_uid}</p></div><span className={`severity-badge ${detail.severity}`}>{titleCase(detail.severity)}</span></div>
      <div className="finding-summary-strip"><span className={`finding-state ${detail.state}`}>{titleCase(detail.state)}</span><span><strong>{Math.round(detail.confidence * 100)}%</strong> evidence confidence</span><span><strong>{detail.activities.length}</strong> activities</span><span><strong>{detail.assets.length}</strong> exact assets</span><span>Last seen <strong>{formatTime(detail.last_seen_at)}</strong></span></div>
      <div className="drawer-tabs">{(["overview", "investigation", "evidence"] as const).map((item) => <button key={item} className={tab === item ? "active" : ""} onClick={() => onTab(item)}>{titleCase(item)}{item === "evidence" && <small>{detail.activities.length + detail.assets.length}</small>}</button>)}</div>
      <div className="drawer-content">{tab === "overview" ? <RuntimeDetectionOverview detail={detail} onOpenAsset={onOpenAsset} canWrite={canWrite} onChanged={loadDetail} /> : tab === "investigation" ? <RuntimeDetectionInvestigation detail={detail} evaluation={evaluations.find((item) => item.rule_uid === detail.rule_uid) ?? null} onOpenActivity={onOpenActivity} onOpenAsset={onOpenAsset} onOpenInvestigation={onOpenInvestigation} canWrite={canWrite} /> : <RuntimeDetectionEvidence detail={detail} onOpenActivity={onOpenActivity} onOpenAsset={onOpenAsset} />}</div>
    </>}
  </aside></div>;
}

function RuntimeDetectionOverview({ detail, onOpenAsset, canWrite, onChanged }: { detail: RuntimeDetectionDetail; onOpenAsset: (id: string) => void; canWrite: boolean; onChanged: () => void }) {
  return <div className="detail-stack">
    <div className="runtime-observation"><span>WHAT DENALI EVALUATED</span><p>{detail.description}</p><small>This conclusion crossed the named rule threshold. It is not a confirmed compromise or proof of malicious intent.</small></div>
    <DetailSection title="Risk and limits"><p className="finding-copy">{detail.risk}</p></DetailSection>
    <DetailSection title="Investigation guidance"><p className="finding-copy">{detail.investigation_guidance}</p></DetailSection>
    <RuntimeResponsePanel detail={detail} canWrite={canWrite} onChanged={onChanged} />
    <DetailSection title="Affected inventory"><div className="affected-list">{detail.assets.map((asset) => <button key={asset.id} onClick={() => onOpenAsset(asset.id)}><span className={`asset-icon ${meta(asset.kind).color}`}>{(() => { const Icon = meta(asset.kind).icon; return <Icon />; })()}</span><span><strong>{asset.display_name}</strong><small>{meta(asset.kind).label} · {titleCase(asset.role)} · {titleCase(asset.assertion_type)}</small><code>{asset.natural_key}</code></span><em>{Math.round(asset.confidence * 100)}% confidence</em><ChevronRight /></button>)}</div></DetailSection>
    <DetailSection title="Detection properties"><div className="property-grid"><Property label="Rule" value={detail.rule_uid} mono /><Property label="State" value={titleCase(detail.state)} /><Property label="First seen" value={formatTime(detail.first_seen_at)} /><Property label="Last evaluated" value={formatTime(detail.last_evaluated_at)} />{Object.entries(detail.attributes).map(([key, value]) => <Property key={key} label={titleCase(key)} value={typeof value === "object" ? JSON.stringify(value) : String(value)} />)}</div></DetailSection>
  </div>;
}

function RuntimeResponsePanel({ detail, canWrite, onChanged }: { detail: RuntimeDetectionDetail; canWrite: boolean; onChanged: () => void }) {
  const [action, setAction] = useState<"preserve_and_investigate" | "disable_agent_runtime" | "revoke_tool_access" | "block_model" | "rotate_execution_identity">("preserve_and_investigate");
  const [target, setTarget] = useState("");
  const [justification, setJustification] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const targetKind = action === "disable_agent_runtime" ? "ai_agent" : action === "revoke_tool_access" ? "ai_tool" : action === "block_model" ? "ai_model" : action === "rotate_execution_identity" ? "identity" : null;
  const eligibleTargets = targetKind ? detail.assets.filter((asset) => asset.kind === targetKind) : detail.assets;

  async function propose() {
    if (!justification.trim() || (targetKind && !target)) return;
    setBusy(true); setError(null);
    try {
      await api.createRuntimeResponse(detail.id, { action_type: action, target_asset_id: target || null, justification: justification.trim() });
      setJustification(""); onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to propose response");
    } finally { setBusy(false); }
  }

  async function review(responseId: string, decision: "approved" | "rejected") {
    setBusy(true); setError(null);
    try {
      await api.reviewRuntimeResponse(detail.id, responseId, decision);
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to review response");
    } finally { setBusy(false); }
  }

  return <DetailSection title="Approval-gated response"><div className="runtime-response-panel">
    <div className="runtime-response-boundary"><ShieldCheck /><span><strong>Approval is recorded; execution remains manual</strong><small>Denali does not mutate cloud resources in this release. A different organization administrator must approve a proposed action.</small></span></div>
    {canWrite && <div className="runtime-response-form"><select value={action} onChange={(event) => { setAction(event.target.value as typeof action); setTarget(""); }}><option value="preserve_and_investigate">Preserve and investigate</option><option value="disable_agent_runtime">Disable agent runtime</option><option value="revoke_tool_access">Revoke tool access</option><option value="block_model">Block model</option><option value="rotate_execution_identity">Rotate execution identity</option></select><select value={target} onChange={(event) => setTarget(event.target.value)}><option value="">{targetKind ? "Select exact linked target" : "No single target"}</option>{eligibleTargets.map((asset) => <option value={asset.id} key={asset.id}>{asset.display_name}</option>)}</select><textarea value={justification} onChange={(event) => setJustification(event.target.value)} maxLength={2000} placeholder="Why is this response proportionate to the linked evidence?" /><button className="primary-action" disabled={busy || !justification.trim() || Boolean(targetKind && !target)} onClick={propose}>Propose response</button></div>}
    {error && <p className="runtime-response-error">{error}</p>}
    <div className="runtime-response-list">{detail.responses.map((response) => <div key={response.id}><span><strong>{titleCase(response.action_type)}</strong><small>{response.target_name ?? "Detection-wide"} · requested {formatTime(response.requested_at)}</small><p>{response.justification}</p></span><span className={`finding-state ${response.state}`}>{titleCase(response.state)}</span>{canWrite && response.state === "awaiting_approval" && <span className="runtime-response-actions"><button disabled={busy} onClick={() => review(response.id, "rejected")}>Reject</button><button disabled={busy} onClick={() => review(response.id, "approved")}>Approve</button></span>}</div>)}{detail.responses.length === 0 && <p className="finding-copy">No response has been proposed. Investigate the evidence before requesting an action.</p>}</div>
  </div></DetailSection>;
}

function RuntimeDetectionInvestigation({ detail, evaluation, onOpenActivity, onOpenAsset, onOpenInvestigation, canWrite }: { detail: RuntimeDetectionDetail; evaluation: RuntimeDetectionEvaluation | null; onOpenActivity: (id: string) => void; onOpenAsset: (id: string) => void; onOpenInvestigation: (id: string) => void; canWrite: boolean }) {
  const packet = useMemo(() => buildRuntimeInvestigationPacket(detail, evaluation, new Date().toISOString()), [detail, evaluation]);
  const authorityLabel = packet.authority.state === "complete" ? "Complete" : packet.authority.state === "not_supported" ? "Not supported" : titleCase(packet.authority.state);

  function downloadPacket() {
    const exportedPacket = buildRuntimeInvestigationPacket(detail, evaluation, new Date().toISOString());
    const blob = new Blob([`${JSON.stringify(exportedPacket, null, 2)}\n`], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `denali-investigation-${detail.id}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return <div className="detail-stack investigation-workbench">
    <DetectionCaseworkControl detection={detail} canWrite={canWrite} onOpenInvestigation={onOpenInvestigation} />
    <div className={`investigation-hero ${packet.authority.state}`}>
      <span className="investigation-hero-icon">{packet.authority.state === "complete" ? <ShieldCheck /> : <CircleAlert />}</span>
      <div><span>DECISION AUTHORITY</span><strong>{authorityLabel} rule evaluation</strong><p>{packet.authority.detail ?? "The rule evaluated its required evidence without a recorded coverage limitation."}</p></div>
      <button className="secondary-action investigation-export" onClick={downloadPacket}><Download />Export packet</button>
    </div>

    <div className="investigation-metric-grid">
      <div className="investigation-metric"><span className={`investigation-metric-icon ${packet.authority.state}`}><ShieldCheck /></span><div><small>Rule authority</small><strong>{authorityLabel}</strong><em>{packet.authority.evaluated_at ? formatTime(packet.authority.evaluated_at) : "No evaluation record"}</em></div></div>
      <div className="investigation-metric"><span className="investigation-metric-icon identity"><Fingerprint /></span><div><small>Exact identities</small><strong>{packet.assets.length}</strong><em>{packet.assets.length === 1 ? "linked inventory key" : "linked inventory keys"}</em></div></div>
      <div className="investigation-metric"><span className="investigation-metric-icon evidence"><Activity /></span><div><small>Evidence chain</small><strong>{packet.activities.length}</strong><em>{packet.activities.length === 1 ? "runtime observation" : "runtime observations"}</em></div></div>
      <div className="investigation-metric"><span className="investigation-metric-icon response"><ShieldCheck /></span><div><small>Response boundary</small><strong>Manual</strong><em>Separate approval required</em></div></div>
    </div>

    <DetailSection title="Evidence decision path"><div className="investigation-chain">
      <div><span className="asset-icon violet"><Activity /></span><small>Observed behavior</small><strong>{packet.activities.length} immutable runtime {packet.activities.length === 1 ? "event" : "events"}</strong><code>{packet.activities[0]?.evidence.locator ?? "No linked runtime locator"}</code></div>
      <ChevronRight />
      <div><span className="asset-icon coral"><Gauge /></span><small>Evaluated rule</small><strong>{detail.rule_uid}</strong><code>{authorityLabel} authority · {packet.authority.incomplete_candidates} incomplete</code></div>
      <ChevronRight />
      <div><span className="asset-icon teal"><Fingerprint /></span><small>Affected identity</small><strong>{packet.assets.length ? `${packet.assets.length} exact inventory ${packet.assets.length === 1 ? "asset" : "assets"}` : "Unresolved"}</strong><code>{packet.assets[0]?.natural_key ?? "No exact inventory key"}</code></div>
    </div></DetailSection>

    <DetailSection title="Coverage and interpretation limits"><div className="investigation-constraints">{packet.constraints.map((constraint, index) => <div key={constraint} className={index === 0 && packet.authority.state === "complete" && packet.authority.incomplete_candidates === 0 && detail.activities.length > 0 && detail.assets.length > 0 ? "advisory" : "attention"}>{index === 0 && packet.authority.state === "complete" && packet.authority.incomplete_candidates === 0 && detail.activities.length > 0 && detail.assets.length > 0 ? <CircleCheck /> : <CircleAlert />}<span>{constraint}</span></div>)}</div></DetailSection>

    <DetailSection title="Exact inventory identities"><div className="investigation-identities">{detail.assets.map((asset) => <button key={asset.id} onClick={() => onOpenAsset(asset.id)}><span className={`asset-icon ${meta(asset.kind).color}`}>{(() => { const Icon = meta(asset.kind).icon; return <Icon />; })()}</span><span><small>{titleCase(asset.role)} · {titleCase(asset.assertion_type)}</small><strong>{asset.display_name}</strong><code>{asset.natural_key}</code></span><span><em>{Math.round(asset.confidence * 100)}%</em><small>{asset.evidence.source_type}</small></span><ChevronRight /></button>)}{detail.assets.length === 0 && <p>No exact inventory identity is linked to this detection.</p>}</div></DetailSection>

    <DetailSection title="Investigation chronology"><div className="investigation-timeline">{packet.chronology.map((item) => {
      const body = <><span className={`investigation-timeline-icon ${item.kind}`}>{item.kind === "activity" ? <Activity /> : item.kind === "response" ? <ShieldCheck /> : item.kind === "evaluation" ? <Gauge /> : <CircleAlert />}</span><span><small>{formatTime(item.occurred_at)} · {titleCase(item.kind)}</small><strong>{item.title}</strong><p>{item.detail}</p>{item.source_locator && <code>{item.source_locator}</code>}</span><em>{titleCase(item.outcome)}</em></>;
      return item.kind === "activity" ? <button key={item.id} onClick={() => onOpenActivity(item.id.replace("activity:", ""))}>{body}<ChevronRight /></button> : <div key={item.id}>{body}</div>;
    })}</div></DetailSection>

    <div className="investigation-response-boundary"><ShieldCheck /><span><strong>Human authorization remains the control point</strong><p>The packet can support triage and review. It cannot approve a response, execute a provider action, or establish malicious intent.</p></span><em>{detail.responses.filter((response) => response.state === "awaiting_approval").length} awaiting approval</em></div>
  </div>;
}

function RuntimeDetectionEvidence({ detail, onOpenActivity, onOpenAsset }: { detail: RuntimeDetectionDetail; onOpenActivity: (id: string) => void; onOpenAsset: (id: string) => void }) {
  return <div className="detail-stack">
    <div className="evidence-principle"><ShieldCheck /><div><strong>{detail.activities.length + detail.assets.length} independent evidence links</strong><p>The detection stores references to immutable activity and exact inventory assertions; it does not copy or invent their evidence.</p></div></div>
    <DetailSection title="Runtime activity evidence"><div className="detection-evidence-list">{detail.activities.map((activity) => <button key={activity.id} onClick={() => onOpenActivity(activity.id)}><span className="asset-icon violet"><Activity /></span><span><strong>{activity.title}</strong><small>{titleCase(activity.role)} · {formatTime(activity.occurred_at)} · {titleCase(activity.outcome)}</small><code>{activity.evidence.source_type} · {activity.evidence.locator}</code></span><ChevronRight /></button>)}</div></DetailSection>
    <DetailSection title="Inventory assertion evidence"><div className="detection-evidence-list">{detail.assets.map((asset) => <button key={asset.id} onClick={() => onOpenAsset(asset.id)}><span className={`asset-icon ${meta(asset.kind).color}`}>{(() => { const Icon = meta(asset.kind).icon; return <Icon />; })()}</span><span><strong>{asset.display_name}</strong><small>{titleCase(asset.role)} · {titleCase(asset.assertion_type)} · {Math.round(asset.confidence * 100)}%</small><code>{asset.evidence.source_type} · {asset.evidence.locator}</code></span><ChevronRight /></button>)}</div></DetailSection>
  </div>;
}

function detectionRuleName(ruleUid: string) {
  if (ruleUid === "DENALI-RUNTIME-ENTRA-FAILURES-001") return "Repeated failed access to an AI application";
  if (ruleUid === "DENALI-RUNTIME-ENTRA-CONSENT-001") return "Consent changed for an unreviewed AI application";
  if (ruleUid === "DENALI-RUNTIME-AWS-UNDECLARED-MODEL-001") return "Observed model absent from the agent declaration";
  if (ruleUid === "DENALI-RUNTIME-AWS-UNAPPROVED-TOOL-001") return "Observed tool is not approved";
  if (ruleUid === "DENALI-RUNTIME-AWS-RISKY-SEQUENCE-001") return "Retrieval followed by a mutating tool action";
  if (ruleUid === "DENALI-RUNTIME-OPENSHELL-BOUNDARY-001") return "Effective policy exceeds its approved boundary";
  if (ruleUid === "DENALI-RUNTIME-OPENSHELL-PROVER-001") return "Required policy domain is not conclusively proven";
  if (ruleUid === "DENALI-RUNTIME-OPENSHELL-CREDENTIAL-001") return "Effective policy added a credentialed destination";
  if (ruleUid === "DENALI-RUNTIME-DENIAL-PATH-001") return "Repeated denials followed by another execution path";
  if (ruleUid === "DENALI-RUNTIME-TELEMETRY-INTEGRITY-001") return "Runtime telemetry interruption or contradiction";
  if (ruleUid === "DENALI-RUNTIME-POLICY-MISMATCH-001") return "Runtime access conflicts with effective policy";
  return titleCase(ruleUid);
}

const AWS_CONNECTION_SCOPES = [
  { id: "aws.bedrock_agents", label: "Bedrock Agents Classic", detail: "Agents and guardrails" },
  { id: "aws.agentcore", label: "Amazon Bedrock AgentCore", detail: "Runtimes, gateways, identities, and memory metadata" },
  { id: "aws.agent_runtime_activity", label: "AgentCore runtime activity", detail: "Metadata-only CloudWatch sessions, traces, model calls, and tool invocations" },
  { id: "aws.bedrock_activity", label: "Bedrock management activity", detail: "Bounded CloudTrail event history" },
  { id: "aws.bedrock_logging", label: "Invocation logging configuration", detail: "Configuration presence, never prompts or responses" },
  { id: "aws.code_to_cloud", label: "Code-to-cloud deployments", detail: "Lambda, ECS, EKS, and SageMaker endpoint identities and runtime roles" },
];

const AZURE_CONNECTION_SCOPES = [
  { id: "azure.ai_services", label: "Azure AI services", detail: "AI service accounts and Azure AI Search" },
  { id: "azure.ai_platform", label: "Azure AI platform", detail: "Machine Learning workspaces and Bot Service" },
  { id: "azure.ai_activity", label: "Azure AI management activity", detail: "Subscription Activity Log metadata; no prompts or responses" },
  { id: "azure.agent_runtime_inventory", label: "Foundry agent inventory", detail: "Exact project, agent, model deployment, and tool identifiers through a read-only custom data-plane role" },
  { id: "azure.agent_runtime_activity", label: "Foundry agent runtime activity", detail: "Server-side metadata-only Application Insights sessions, model calls, and tool invocations" },
  { id: "azure.code_to_cloud", label: "Code-to-cloud deployments", detail: "Container Apps, Function Apps, and AKS cluster identities, revisions, images, and managed identities" },
];

const ENTRA_CONNECTION_SCOPES = [
  { id: "entra.ai_applications", label: "AI application inventory", detail: "Catalog-matched enterprise applications and service-principal context" },
  { id: "entra.permissions", label: "OAuth permissions", detail: "Delegated grants and application-role assignments" },
  { id: "entra.sign_ins", label: "AI application sign-ins", detail: "Bounded sign-in metadata; no tokens or IP addresses retained" },
  { id: "entra.directory_audits", label: "Application directory changes", detail: "Bounded application-management audit metadata" },
];

const GCP_CONNECTION_SCOPES = [
  { id: "gcp.vertex_ai", label: "Vertex AI", detail: "Runtime, model, dataset, pipeline, and notebook resources" },
  { id: "gcp.agent_builder", label: "Agent Builder and Dialogflow", detail: "Discovery Engine and conversational agent resources" },
  { id: "gcp.ai_activity", label: "Google Cloud AI management activity", detail: "Cloud Audit Log metadata; no prompts or responses" },
  { id: "gcp.code_to_cloud", label: "Code-to-cloud deployments", detail: "Cloud Run, Cloud Run functions, and GKE cluster identities, revisions, images, and service accounts" },
];

const GITHUB_CONNECTION_SCOPES = [
  { id: "github.repository_metadata", label: "Repository metadata", detail: "Immutable repository identity and basic metadata" },
  { id: "github.repository_contents", label: "Source revision access", detail: "Read the default Git revision; no source writes" },
  { id: "github.actions_workflows", label: "GitHub Actions workflows", detail: "Workflow inventory only; no workflow runs, secrets, or writes" },
];

const AZURE_REPOS_CONNECTION_SCOPES = [
  { id: "azure_repos.repository_metadata", label: "Repository metadata", detail: "Immutable repository and project identity" },
  { id: "azure_repos.repository_contents", label: "Source revision access", detail: "Read the default Git revision; no source writes" },
];

const GOOGLE_WORKSPACE_CONNECTION_SCOPES = [
  { id: "google_workspace.gemini_activity", label: "Gemini in Workspace activity", detail: "Bounded Gemini feature-use metadata; no prompts, responses, or IP addresses" },
  { id: "google_workspace.oauth_activity", label: "AI OAuth application activity", detail: "Catalog-matched OAuth authorization and use events from the bounded audit window" },
];

function connectionScopes(provider: ConnectionProvider) {
  return provider === "aws" ? AWS_CONNECTION_SCOPES
    : provider === "azure" ? AZURE_CONNECTION_SCOPES
      : provider === "entra" ? ENTRA_CONNECTION_SCOPES
      : provider === "gcp" ? GCP_CONNECTION_SCOPES
        : provider === "azure_repos" ? AZURE_REPOS_CONNECTION_SCOPES
        : provider === "github" ? GITHUB_CONNECTION_SCOPES
          : GOOGLE_WORKSPACE_CONNECTION_SCOPES;
}

function defaultConnectionScopeIds(provider: ConnectionProvider) {
  return connectionScopes(provider)
    .filter((scope) => scope.id !== "azure.agent_runtime_inventory")
    .map((scope) => scope.id);
}

export function ConnectionsPage({
  connections,
  selectedId,
  showCreate,
  navigation,
  onSelect,
  onShowCreate,
  onChanged,
  onOperationAccepted,
  entraSetupReturn,
  githubSetupReturn,
  azureReposSetupReturn,
  canWrite,
  temporaryReadOnly = false,
}: {
  connections: Connection[];
  selectedId?: string;
  showCreate: boolean;
  navigation: FilterNavigation;
  onSelect: (id: string, mode?: "push" | "replace") => void;
  onShowCreate: (visible: boolean) => void;
  onChanged: () => Promise<void>;
  onOperationAccepted: (connectionId: string, kind: ConnectionOperationKind) => void;
  entraSetupReturn: EntraSetupReturn | null;
  githubSetupReturn: GitHubSetupReturn | null;
  azureReposSetupReturn: AzureReposSetupReturn | null;
  canWrite: boolean;
  temporaryReadOnly?: boolean;
}) {
  const provider = (["aws", "azure", "azure_repos", "entra", "gcp", "github", "google_workspace"] as const).includes(navigation.values.provider as ConnectionProvider)
    ? navigation.values.provider as ConnectionProvider
    : "aws";
  const [displayName, setDisplayName] = useState("");
  const [accountId, setAccountId] = useState("");
  const [partition, setPartition] = useState<AwsConnectionCreate["partition"]>("aws");
  const [deploymentRegion, setDeploymentRegion] = useState("us-east-1");
  const [awsRoleName, setAwsRoleName] = useState("DenaliSecurityAuditRole");
  const [coverageMode, setCoverageMode] = useState<AwsConnectionCreate["coverage_mode"]>("automatic");
  const [selectedFunctionArn, setSelectedFunctionArn] = useState("");
  const [selectedExecutionRoleArn, setSelectedExecutionRoleArn] = useState("");
  const [selectedModelId, setSelectedModelId] = useState("");
  const [regions, setRegions] = useState("us-east-1");
  const [scopes, setScopes] = useState(() => defaultConnectionScopeIds(provider));
  const [azureTenantId, setAzureTenantId] = useState("");
  const [azureReposTenantId, setAzureReposTenantId] = useState("");
  const [azureReposOrganization, setAzureReposOrganization] = useState("");
  const [entraTenantId, setEntraTenantId] = useState("");
  const [workspaceAdminEmail, setWorkspaceAdminEmail] = useState("");
  const [azureLaunches, setAzureLaunches] = useState<Record<string, AzureSetupLaunch>>({});
  const [azureCompletionCode, setAzureCompletionCode] = useState<Record<string, string>>({});
  const [gcpLaunches, setGcpLaunches] = useState<Record<string, GcpSetupLaunch>>({});
  const [gcpCompletionCode, setGcpCompletionCode] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [nativeRequested, setNativeRequested] = useState(false);
  const [catalog, setCatalog] = useState<ConnectionCatalog | null>(null);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [catalogLoading, setCatalogLoading] = useState(true);
  const catalogRequest = useRef(0);
  const pageMounted = useRef(true);
  const connectionsRoot = useRef<HTMLDivElement>(null);
  const restoreSetupFocus = useRef<"add" | "manage" | "detail" | null>(null);
  const nativeCreateRequest = useRef(0);
  const nativeCreatePending = useRef(false);
  const nativeCreateContext = useRef<number | null>(null);
  const nativeFormContext = useRef({ key: "", revision: 0 });
  const nativeFormKey = `${provider}:${showCreate}:${canWrite}:${nativeRequested}:${navigation.values.manage ?? ""}:${navigation.values.onboarding ?? ""}`;
  if (nativeFormContext.current.key !== nativeFormKey) nativeFormContext.current = { key: nativeFormKey, revision: nativeFormContext.current.revision + 1 };
  const [workflowError, setWorkflowError] = useState<string | null>(null);
  const [workflowLoading, setWorkflowLoading] = useState(false);
  const [workflowPlatformId, setWorkflowPlatformId] = useState<string | undefined>();
  const [workflowRetry, setWorkflowRetry] = useState(0);
  const [wizardPhase, setWizardPhase] = useState<ConnectionJourneyPhase>("grant");
  const creating = busy === "create" && nativeCreateContext.current === nativeFormContext.current.revision;
  const setupOpen = canWrite && showCreate;
  const nativeEvidenceOptions = provider === "aws" && coverageMode === "selected-resource" ? connectionScopes(provider).filter((scope) => scope.id === "aws.code_to_cloud") : connectionScopes(provider);
  const selected = connections.find((connection) => connection.id === selectedId) ?? connections[0];
  const managedConnection = connections.find((connection) => connection.id === navigation.values.manage);
  const wizardCatalog = catalog?.items.map((item) => managedConnection && item.provider === provider && !item.shared_enabled
    ? { ...item, onboarding_path: "unavailable" as const, reason: "Reusable access cannot currently be managed for this organization. Its existing configuration is preserved. Check access status or contact an organization administrator." }
    : item) ?? [];
  const catalogItem = wizardCatalog.find((item) => item.provider === provider);
  const onboardingPath = connectionOnboardingPath(catalogItem, nativeRequested);

  useEffect(() => {
    if (setupOpen || !restoreSetupFocus.current) return;
    const target = connectionsRoot.current?.querySelector<HTMLElement>(`[data-connector-focus="${restoreSetupFocus.current}"]`);
    if (target) { target.focus(); restoreSetupFocus.current = null; }
  }, [setupOpen, selected?.id]);

  function closeSetup() {
    restoreSetupFocus.current = managedConnection ? "manage" : "add";
    if (managedConnection) onSelect(managedConnection.id);
    else onShowCreate(false);
  }

  const refreshCatalog = useCallback(async () => {
    const request = ++catalogRequest.current;
    setCatalogLoading(true);
    setCatalogError(null);
    try {
      const result = await api.connectionCatalog();
      if (pageMounted.current && request === catalogRequest.current) setCatalog(result);
    }
    catch (cause) { if (pageMounted.current && request === catalogRequest.current) setCatalogError(cause instanceof Error ? cause.message : "Connection methods could not be loaded"); }
    finally { if (pageMounted.current && request === catalogRequest.current) setCatalogLoading(false); }
  }, []);

  useEffect(() => {
    pageMounted.current = true;
    void refreshCatalog();
    return () => { pageMounted.current = false; catalogRequest.current += 1; nativeCreateRequest.current += 1; };
  }, [refreshCatalog]);

  useEffect(() => {
    const workflowId = navigation.values.onboarding;
    setWorkflowError(null);
    setWorkflowPlatformId(undefined);
    setWorkflowLoading(false);
    if (!workflowId) return;
    if (!/^[0-9a-f-]{36}$/i.test(workflowId)) {
      setWorkflowError("This connection setup link is invalid. Close setup to start a new connection.");
      return;
    }
    let cancelled = false;
    setWorkflowLoading(true);
    void api.onboardingWorkflow(workflowId).then((workflow) => {
      if (cancelled) return;
      navigation.update({ new: "1", provider: workflow.provider, ...(workflow.connection_id ? { manage: workflow.connection_id } : {}) }, "replace");
      setWorkflowPlatformId(workflow.platform_connection_id ?? undefined);
      setWizardPhase(workflow.stage === "select_repositories" ? "grant" : "verify");
      if (workflow.status === "failed") setActionError("Provider authorization was not completed. Review access and try again.");
    }).catch((cause) => {
      if (!cancelled) setWorkflowError(cause instanceof Error ? cause.message : "This setup belongs to another organization or is no longer available.");
    }).finally(() => { if (!cancelled) setWorkflowLoading(false); });
    return () => { cancelled = true; };
  }, [navigation.values.onboarding, workflowRetry]);

  function attachedConnection(connection: Connection) {
    restoreSetupFocus.current = "detail";
    onSelect(connection.id);
    setNativeRequested(false);
    setActionNotice(`${connection.display_name} is selected below. Review its access verification and evidence collection.`);
  }

  useEffect(() => {
    setScopes(provider === "aws" && coverageMode === "selected-resource" ? ["aws.code_to_cloud"] : defaultConnectionScopeIds(provider));
  }, [provider]);

  useEffect(() => {
    if (!showCreate && selected && selected.id !== selectedId) onSelect(selected.id, "replace");
    if (!showCreate && !selected && selectedId) onSelect("", "replace");
  }, [onSelect, selected, selectedId, showCreate]);

  function selectProvider(next: ConnectionProvider) {
    setNativeRequested(false);
    setWizardPhase("grant");
    setActionError(null);
    setActionNotice(null);
    navigation.update({ provider: next, new: "1", manage: null, onboarding: null });
  }

  async function createConnection(event: React.FormEvent) {
    event.preventDefault();
    if (busy !== null || nativeCreatePending.current) return;
    nativeCreatePending.current = true;
    const request = ++nativeCreateRequest.current;
    const context = nativeFormContext.current.revision;
    nativeCreateContext.current = context;
    const current = () => pageMounted.current && nativeCreateRequest.current === request && nativeFormContext.current.revision === context;
    setBusy("create");
    setActionError(null);
    setActionNotice(null);
    try {
      const payload: AwsConnectionCreate | AzureConnectionCreate | AzureReposConnectionCreate | EntraConnectionCreate | GcpConnectionCreate | GitHubConnectionCreate | GoogleWorkspaceConnectionCreate = provider === "aws" ? {
          provider: "aws",
          display_name: displayName,
          account_id: accountId,
          partition,
          deployment_region: deploymentRegion,
          coverage_mode: coverageMode,
          regions: coverageMode === "selected-resource" ? [deploymentRegion] : coverageMode === "selected" ? regions.split(",").map((region) => region.trim()).filter(Boolean) : [],
          ...(coverageMode === "selected-resource" ? { selected_resource: { kind: "lambda_zip" as const, function_arn: selectedFunctionArn, execution_role_arn: selectedExecutionRoleArn, expected_model_id: selectedModelId } } : {}),
          declared_scopes: coverageMode === "selected-resource" ? ["aws.code_to_cloud"] : scopes,
          role_name: awsRoleName,
        } : provider === "azure" ? {
          provider: "azure",
          display_name: displayName,
          tenant_id: azureTenantId,
          cloud: "AzureCloud",
          declared_scopes: scopes,
        } : provider === "entra" ? {
          provider: "entra",
          display_name: displayName,
          tenant_id: entraTenantId,
          declared_scopes: scopes,
        } : provider === "azure_repos" ? {
          provider: "azure_repos",
          display_name: displayName,
          tenant_id: azureReposTenantId,
          organization: azureReposOrganization,
          declared_scopes: scopes,
        } : provider === "gcp" ? {
          provider: "gcp",
          display_name: displayName,
          declared_scopes: scopes,
        } : provider === "github" ? {
          provider: "github",
          display_name: displayName,
          declared_scopes: scopes,
        } : {
          provider: "google_workspace",
          display_name: displayName,
          admin_email: workspaceAdminEmail,
          declared_scopes: scopes,
        };
      const created = await api.createConnection(payload);
      if (!current()) return;
      await onChanged();
      if (!current()) return;
      restoreSetupFocus.current = "detail";
      onSelect(created.id);
      onShowCreate(false);
      setActionNotice(`${created.display_name} onboarding plan created. Continue with the provider setup steps below.`);
      setDisplayName("");
      setAccountId("");
      setAwsRoleName("DenaliSecurityAuditRole");
      setAzureTenantId("");
      setAzureReposTenantId("");
      setAzureReposOrganization("");
      setEntraTenantId("");
      setWorkspaceAdminEmail("");
    } catch (cause) {
      if (current()) setActionError(cause instanceof Error ? cause.message : "Unable to create connection");
    } finally {
      if (nativeCreateRequest.current === request) nativeCreatePending.current = false;
      if (pageMounted.current && nativeCreateRequest.current === request) setBusy(null);
    }
  }

  async function validateConnection(connection: Connection) {
    if (!connectionActionAvailable(connection, "validate")) { setActionError("Access verification is unavailable for this connection. Refresh its status or review organization access."); return; }
    setBusy(`validate:${connection.id}`);
    setActionError(null);
    setActionNotice(null);
    try {
      const accepted = await api.validateConnection(connection.id);
      onOperationAccepted(connection.id, "validation");
      setActionNotice(accepted.status === "already_running" ? `${connection.display_name} validation is already running.` : `${connection.display_name} validation started in the background.`);
      await waitForValidation(connection, 150);
      setActionNotice(`${connection.display_name} validation completed. Healthy results continue to first evidence collection automatically.`);
    } catch (cause) {
      setActionNotice(null);
      setActionError(cause instanceof Error ? cause.message : "Unable to validate connection");
    } finally {
      setBusy(null);
    }
  }

  async function waitForValidation(connection: Connection, maxAttempts: number) {
    const previousValidation = connection.last_validated_at ?? null;
    await waitForAcceptedOperation({
      fetchCurrent: () => api.connection(connection.id),
      isRunning: (current) => current.validation_state === "running",
      isComplete: (current) => current.last_validated_at !== previousValidation,
      maxAttempts,
      stoppedMessage: "Validation stopped before a result was recorded.",
      timeoutMessage: "Validation is still running. Refresh shortly to see its result.",
    });
    await onChanged();
  }

  async function waitForCollection(
    connection: Connection,
    kind: ConnectionCollectionKind,
  ) {
    const stateField = `${kind}_collection_state` as const;
    await waitForAcceptedOperation({
      fetchCurrent: () => api.connection(connection.id),
      isRunning: (current) => current[stateField] === "running",
      isComplete: (current) => collectionResultsChanged(connection, current, [kind]),
      stoppedMessage: `${kind === "source" ? "Source" : kind === "evidence" ? "Evidence" : "Deployment"} collection stopped before a result was recorded.`,
      timeoutMessage: `${kind === "source" ? "Source" : kind === "evidence" ? "Evidence" : "Deployment"} collection is still running. Refresh shortly to see its result.`,
    });
    await onChanged();
  }

  async function launchConnection(connection: Connection) {
    const launchWindow = window.open("about:blank", "_blank");
    if (!launchWindow) {
      setActionError("Allow pop-ups for Denali, then select Launch in AWS again.");
      return;
    }
    launchWindow.opener = null;
    let navigated = false;
    setBusy(`launch:${connection.id}`);
    setActionError(null);
    try {
      const launch = await api.launchCloudFormation(connection.id);
      onOperationAccepted(connection.id, "validation");
      launchWindow.location.replace(launch.launch_url);
      navigated = true;
      await waitForValidation(connection, 525);
    } catch (cause) {
      if (!navigated) launchWindow.close();
      setActionError(cause instanceof Error ? cause.message : "Unable to launch AWS");
    } finally {
      setBusy(null);
    }
  }

  async function downloadCloudFormation(connection: Connection) {
    setBusy(`download:${connection.id}`);
    setActionError(null);
    try {
      const template = await api.cloudFormationTemplate(connection.id);
      const url = URL.createObjectURL(template);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `denali-${connection.configuration.account_id ?? connection.id}.yaml`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to download CloudFormation template");
    } finally {
      setBusy(null);
    }
  }

  async function prepareAzureSetup(connection: Connection) {
    setBusy(`launch:${connection.id}`);
    setActionError(null);
    try {
      const launch = await api.launchAzureSetup(connection.id);
      setAzureLaunches((current) => ({ ...current, [connection.id]: launch }));
      await onChanged();
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to prepare Azure setup");
    } finally {
      setBusy(null);
    }
  }

  async function completeAzureSetup(connection: Connection) {
    const completionCode = azureCompletionCode[connection.id]?.trim();
    if (!completionCode) {
      setActionError("Paste the completion code printed by the Azure setup script.");
      return;
    }
    setBusy(`complete:${connection.id}`);
    setActionError(null);
    setActionNotice(null);
    try {
      const accepted = await api.completeAzureSetup(connection.id, completionCode);
      onOperationAccepted(connection.id, "validation");
      setActionNotice(accepted.status === "already_running" ? "Azure setup is recorded and validation is already running." : "Azure setup is recorded. Validation started in the background.");
      await waitForValidation(connection, 525);
      setAzureCompletionCode((current) => ({ ...current, [connection.id]: "" }));
      setActionNotice("Azure validation completed. Healthy results continue to first evidence collection automatically.");
    } catch (cause) {
      setActionNotice(null);
      setActionError(cause instanceof Error ? cause.message : "Unable to complete Azure setup");
    } finally {
      setBusy(null);
    }
  }

  async function prepareEntraSetup(connection: Connection) {
    setBusy(`launch:${connection.id}`);
    setActionError(null);
    try {
      const launch = await api.launchEntraSetup(connection.id);
      window.location.assign(launch.consent_url);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to open Microsoft Entra consent");
      setBusy(null);
    }
  }

  async function collectEntraEvidence(connection: Connection) {
    if (!connectionActionAvailable(connection, "collect")) { setActionError("Verify current connection access before collecting evidence."); return; }
    setBusy(`collect-entra:${connection.id}`);
    setActionError(null);
    setActionNotice(null);
    try {
      const accepted = await api.collectEntraEvidence(connection.id);
      onOperationAccepted(connection.id, "evidence");
      setActionNotice(accepted.status === "already_running" ? "Microsoft Entra evidence collection is already running." : "Microsoft Entra evidence collection accepted. It continues safely in the background.");
      await waitForCollection(connection, "evidence");
      setActionNotice("Microsoft Entra evidence collection completed.");
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to collect Microsoft Entra evidence");
    } finally {
      setBusy(null);
    }
  }

  async function completeGoogleWorkspaceSetup(connection: Connection) {
    setBusy(`complete:${connection.id}`);
    setActionError(null);
    setActionNotice(null);
    try {
      const accepted = await api.completeGoogleWorkspaceSetup(connection.id);
      onOperationAccepted(connection.id, "validation");
      setActionNotice(accepted.status === "already_running" ? "Google Workspace authorization is recorded and validation is already running." : "Google Workspace authorization is recorded. Validation started in the background.");
      await waitForValidation(connection, 150);
      setActionNotice("Google Workspace validation completed. Healthy results continue to first evidence collection automatically.");
    } catch (cause) {
      setActionNotice(null);
      setActionError(cause instanceof Error ? cause.message : "Unable to verify Google Workspace authorization");
    } finally {
      setBusy(null);
    }
  }

  async function collectGoogleWorkspaceEvidence(connection: Connection) {
    if (!connectionActionAvailable(connection, "collect")) { setActionError("Verify current connection access before collecting evidence."); return; }
    setBusy(`collect-workspace:${connection.id}`);
    setActionError(null);
    setActionNotice(null);
    try {
      const accepted = await api.collectGoogleWorkspaceEvidence(connection.id);
      onOperationAccepted(connection.id, "evidence");
      setActionNotice(accepted.status === "already_running" ? "Google Workspace evidence collection is already running." : "Google Workspace evidence collection accepted. It continues safely in the background.");
      await waitForCollection(connection, "evidence");
      setActionNotice("Google Workspace evidence collection completed.");
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to collect Google Workspace evidence");
    } finally {
      setBusy(null);
    }
  }

  async function prepareGcpSetup(connection: Connection) {
    setBusy(`launch:${connection.id}`);
    setActionError(null);
    try {
      const launch = await api.launchGcpSetup(connection.id);
      setGcpLaunches((current) => ({ ...current, [connection.id]: launch }));
      await onChanged();
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to prepare Google Cloud setup");
    } finally {
      setBusy(null);
    }
  }

  async function completeGcpSetup(connection: Connection) {
    const completionCode = gcpCompletionCode[connection.id]?.trim();
    if (!completionCode) {
      setActionError("Paste the completion code printed by the Google Cloud setup script.");
      return;
    }
    setBusy(`complete:${connection.id}`);
    setActionError(null);
    setActionNotice(null);
    try {
      const accepted = await api.completeGcpSetup(connection.id, completionCode);
      onOperationAccepted(connection.id, "validation");
      setActionNotice(accepted.status === "already_running" ? "Google Cloud setup is recorded and validation is already running." : "Google Cloud setup is recorded. Validation started in the background.");
      await waitForValidation(connection, 525);
      setGcpCompletionCode((current) => ({ ...current, [connection.id]: "" }));
      setActionNotice("Google Cloud validation completed. Healthy results continue to first evidence collection automatically.");
    } catch (cause) {
      setActionNotice(null);
      setActionError(cause instanceof Error ? cause.message : "Unable to complete Google Cloud setup");
    } finally {
      setBusy(null);
    }
  }

  async function collectGcpDeployments(connection: Connection) {
    if (!connectionActionAvailable(connection, "collect")) { setActionError("Verify current connection access before collecting evidence."); return; }
    setBusy(`collect-gcp:${connection.id}`);
    setActionError(null);
    setActionNotice(null);
    try {
      const accepted = await api.collectGcpDeployments(connection.id);
      onOperationAccepted(connection.id, "deployment");
      setActionNotice(accepted.status === "already_running" ? "Google Cloud evidence collection is already running." : "Google Cloud evidence collection accepted. It continues safely in the background.");
      await waitForCollection(connection, "deployment");
      setActionNotice("Google Cloud evidence collection completed.");
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to collect GCP deployments");
    } finally {
      setBusy(null);
    }
  }

  async function collectAzureDeployments(connection: Connection) {
    await collectCloudEvidence(connection, "Azure", () => api.collectAzureDeployments(connection.id));
  }

  async function collectAwsDeployments(connection: Connection) {
    await collectCloudEvidence(connection, "AWS", () => api.collectAwsDeployments(connection.id));
  }

  async function collectCloudEvidence(connection: Connection, label: string, collect: () => Promise<{ status: string }>) {
    if (!connectionActionAvailable(connection, "collect")) { setActionError("Verify current connection access before collecting evidence."); return; }
    setBusy(`collect-${connection.provider}:${connection.id}`);
    setActionError(null);
    setActionNotice(null);
    try {
      const accepted = await collect();
      const kinds = selectedCollectionKinds(connection);
      for (const kind of kinds) onOperationAccepted(connection.id, kind);
      setActionNotice(accepted.status === "already_running" ? `${label} evidence collection is already running.` : `${label} evidence collection accepted. It continues safely in the background.`);
      const current = await waitForAcceptedOperation({
        fetchCurrent: () => api.connection(connection.id),
        isRunning: (current) => connectionCollectionStatus(current, kinds).running,
        isComplete: (current) => collectionResultsChanged(connection, current, kinds),
        stoppedMessage: `${label} evidence collection stopped before every selected plane recorded a result.`,
        timeoutMessage: `${label} evidence collection is still running. Refresh shortly to see its result.`,
      });
      await onChanged();
      setActionNotice(connectionCollectionStatus(current).complete ? `${label} evidence collection completed.` : `${label} evidence collection finished with incomplete coverage. Review the collection results.`);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : `Unable to collect ${label} evidence`);
    } finally {
      setBusy(null);
    }
  }

  async function prepareGitHubSetup(connection: Connection) {
    setBusy(`launch:${connection.id}`);
    setActionError(null);
    try {
      const launch = await api.launchGitHubSetup(connection.id);
      window.location.assign(launch.install_url);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to open GitHub App setup");
      setBusy(null);
    }
  }

  async function collectGitHubSource(connection: Connection, retryOf?: string) {
    if (!connectionActionAvailable(connection, "collect")) { setActionError("Verify current connection access before collecting evidence."); return; }
    setBusy(`collect:${connection.id}`);
    setActionError(null);
    setActionNotice(null);
    try {
      const accepted = await api.collectGitHubSource(connection.id, retryOf);
      onOperationAccepted(connection.id, "source");
      setActionNotice(accepted.status === "already_running" ? "GitHub source collection is already running and will resume automatically." : "GitHub source collection accepted. Resumable batches continue safely in the background; this page refreshes automatically.");
      await onChanged();
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to collect GitHub source");
    } finally {
      setBusy(null);
    }
  }

  async function prepareAzureReposSetup(connection: Connection) {
    setBusy(`launch:${connection.id}`);
    setActionError(null);
    try {
      const launch = await api.launchAzureReposSetup(connection.id);
      window.location.assign(launch.authorize_url);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to authorize Azure Repos");
      setBusy(null);
    }
  }

  async function completeAzureReposSetup(connection: Connection, repositoryIds: string[]) {
    setBusy(`complete:${connection.id}`);
    setActionError(null);
    try {
      await api.completeAzureReposSetup(connection.id, repositoryIds);
      onOperationAccepted(connection.id, "validation");
      await waitForValidation(connection, 150);
      setActionNotice("Azure Repos selection verified and validation completed.");
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to complete Azure Repos setup");
    } finally {
      setBusy(null);
    }
  }

  async function collectAzureReposSource(connection: Connection) {
    if (!connectionActionAvailable(connection, "collect")) { setActionError("Verify current connection access before collecting evidence."); return; }
    setBusy(`collect:${connection.id}`);
    setActionError(null);
    try {
      await api.collectAzureReposSource(connection.id);
      onOperationAccepted(connection.id, "source");
      await waitForCollection(connection, "source");
      setActionNotice("Azure Repos source collection completed.");
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to collect Azure Repos source");
    } finally {
      setBusy(null);
    }
  }

  async function disableConnection(connection: Connection) {
    const shared = connection.credential_reference.type.startsWith("platform_shared_");
    if (!window.confirm(shared ? `Disconnect ${connection.display_name} from Denali? This stops Denali validation and collection only. Other applications and collected evidence are unchanged.` : `Disable ${connection.display_name}? Scheduled collection must stop using this connection.`)) return;
    setBusy(`disable:${connection.id}`);
    setActionError(null);
    try {
      await api.disableConnection(connection.id);
      await onChanged();
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to disable connection");
    } finally {
      setBusy(null);
    }
  }

  async function deleteConnection(connection: Connection) {
    const confirmation = window.prompt(
      `Type “${connection.display_name}” to delete its configuration. Collected evidence is retained.`,
    );
    if (confirmation === null) return;
    setBusy(`delete:${connection.id}`);
    setActionError(null);
    try {
      await api.deleteConnection(connection.id, confirmation);
      await onChanged();
      onSelect("", "replace");
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Unable to delete connection");
    } finally {
      setBusy(null);
    }
  }

  return <div ref={connectionsRoot} className="page-stack connections-page">
    {!setupOpen && <section className="page-intro connection-intro">
      <div><span className="eyebrow">EVIDENCE SOURCES</span><h2>Connect and manage your evidence sources.</h2><p>Grant read-only access, verify the selected resources, then collect evidence. Existing connections and their saved access stay unchanged.</p></div>
      {canWrite && <div className="connection-intro-actions">
        <button data-connector-focus="add" className="primary-action" onClick={() => { setNativeRequested(false); setWizardPhase("grant"); onShowCreate(!showCreate); }}><Plus /> {showCreate ? "Close setup" : "Add connection"}</button>
      </div>}
    </section>}
    {!canWrite && !temporaryReadOnly && <section className="read-only-banner"><ShieldCheck /><div><strong>Read-only organization role</strong><span>An organization admin must create, validate, disable, or delete connections.</span></div></section>}
    {!setupOpen && <section className="connection-boundary"><ShieldCheck /><div><strong>Connection health is not a risk verdict.</strong><span>A healthy connection means the configured role and declared validation calls worked. It does not mean collection is complete, findings are absent, or the connected environment is safe.</span></div></section>}
    {entraSetupReturn && <div className={`connection-consent-return ${entraSetupReturn.state}`}>
      {entraSetupReturn.state === "succeeded" ? <CircleCheck /> : <CircleAlert />}
      <span><strong>{entraSetupReturn.state === "succeeded" ? "Microsoft Entra admin consent recorded" : "Microsoft Entra admin consent was not completed"}</strong><small>{entraSetupReturn.state === "succeeded" ? "Denali verified the one-time callback, bound the exact customer tenant, discarded the setup state, and started read-only Microsoft Graph validation." : entraSetupReturn.detail ?? "Return to this connection and launch consent again. No tenant access was recorded."}</small></span>
    </div>}
    {githubSetupReturn && <div className={`connection-consent-return ${githubSetupReturn.state}`}>
      {githubSetupReturn.state === "succeeded" ? <CircleCheck /> : <CircleAlert />}
      <span><strong>{githubSetupReturn.state === "succeeded" ? "GitHub App installation verified" : "GitHub App installation could not be verified"}</strong><small>{githubSetupReturn.state === "succeeded" ? "Denali confirmed the signed-in installer could access this exact installation, recorded its current repository IDs, discarded the temporary user token, and started read-only validation." : githubSetupReturn.detail ?? "Return to the connection and try the GitHub App setup again."}</small></span>
    </div>}
    {azureReposSetupReturn && <div className={`connection-consent-return ${azureReposSetupReturn.state === "select" ? "succeeded" : "failed"}`}>
      {azureReposSetupReturn.state === "select" ? <CircleCheck /> : <CircleAlert />}
      <span><strong>{azureReposSetupReturn.state === "select" ? "Azure DevOps access verified" : "Azure DevOps authorization failed"}</strong><small>{azureReposSetupReturn.state === "select" ? "Choose the exact repositories below. Denali discarded the temporary user token and will independently verify its app identity before saving your selection." : "Return to the Azure Repos connection and authorize again. No repository boundary was recorded."}</small></span>
    </div>}
    {actionNotice && <div className="connection-notice" role="status" aria-live="polite"><CircleCheck aria-hidden="true" /><span>{actionNotice}</span></div>}
    {actionError && <div className="connection-error" role="alert"><CircleAlert aria-hidden="true" /><span>{actionError}</span></div>}
    {selected && <ConnectionOperationStatus connection={selected} busy={busy} />}
    {canWrite && showCreate && <ConnectionOnboardingWizard items={wizardCatalog} provider={provider} loading={catalogLoading || workflowLoading} loadingLabel={workflowLoading ? "Restoring your saved connection setup…" : undefined} error={catalogError ?? workflowError} nativeRequested={nativeRequested} phase={wizardPhase} managing={Boolean(managedConnection)} onProvider={selectProvider} onNative={setNativeRequested} onRetry={() => { if (workflowError) setWorkflowRetry((retry) => retry + 1); else void refreshCatalog(); }} onClose={closeSetup}>
    {onboardingPath === "shared" && <div className="connection-wizard-adapter" key={`${provider}:${managedConnection?.id ?? "new"}`}>
      {provider === "aws" && <SharedAwsPilot canWrite={canWrite} onChanged={onChanged} connection={managedConnection} supportedCoverageModes={wizardCatalog.find((item) => item.provider === "aws")?.supported_coverage_modes} onAttached={attachedConnection} onProgress={setWizardPhase} />}
      {provider === "gcp" && <SharedGcpPilot canWrite={canWrite} onChanged={onChanged} connection={managedConnection} onAttached={attachedConnection} onProgress={setWizardPhase} />}
      {provider === "google_workspace" && <SharedGoogleWorkspacePilot canWrite={canWrite} onChanged={onChanged} connection={managedConnection} onAttached={attachedConnection} onProgress={setWizardPhase} />}
      {(provider === "azure" || provider === "entra") && <SharedMicrosoftPilot provider={provider} canWrite={canWrite} onChanged={onChanged} connection={managedConnection} onAttached={attachedConnection} onProgress={setWizardPhase} />}
      {provider === "github" && <SharedGitHubPilot canWrite={canWrite} onChanged={onChanged} connection={managedConnection} workflowId={navigation.values.onboarding} onAttached={attachedConnection} onProgress={setWizardPhase} />}
      {provider === "azure_repos" && <SharedAzureReposPilot canWrite={canWrite} onChanged={onChanged} connection={managedConnection} platformId={workflowPlatformId} onAttached={attachedConnection} onProgress={setWizardPhase} />}
    </div>}
    {onboardingPath === "native" && <form className={`connection-create${creating ? " submitting" : ""}`} aria-busy={creating} onSubmit={(event) => void createConnection(event)}>
      <fieldset className="connection-create-lock" disabled={creating}>
      <div className="connection-create-head"><div><span>NEW CONNECTION</span><h3>{CONNECTION_PROVIDER_LABELS[provider]}</h3><p>{provider === "aws" ? "CloudFormation creates one read-only role with an external-ID trust condition. No access keys are created or stored." : provider === "azure" ? "Denali’s multi-tenant application receives Reader only on subscriptions you select in Azure Cloud Shell. No customer client secret is created or stored." : provider === "azure_repos" ? "Microsoft sign-in proves access to one Azure DevOps organization. Denali then uses its read-only service principal for exact repositories; no PAT or user token is stored." : provider === "entra" ? "A tenant administrator grants Denali application-only Microsoft Graph read permissions. Denali stores the tenant boundary, not access tokens or customer credentials." : provider === "gcp" ? "Denali creates a unique keyless service account for this connection. Google Cloud Shell grants it bounded read roles only on projects you select; no customer key or user token is stored." : provider === "google_workspace" ? "A Workspace super administrator authorizes Denali’s service account for one disclosed read-only audit scope. Denali stores the domain boundary and delegated admin identity, never a customer token or JSON key." : "Install Denali’s GitHub App on repositories you select. Denali uses short-lived, exact-repository installation tokens and never stores a personal access token or GitHub user token."}</p></div><span className="provider-mark">{provider === "aws" ? "AWS" : provider === "azure" ? "AZURE" : provider === "azure_repos" ? "AZURE REPOS" : provider === "entra" ? "ENTRA" : provider === "gcp" ? "GCP" : provider === "google_workspace" ? "WORKSPACE" : "GITHUB"}</span></div>
      <div className="connection-form-grid">
        <label><span>Connection name</span><input required maxLength={120} value={displayName} onChange={(event) => setDisplayName(event.target.value)} placeholder={`Production ${CONNECTION_PROVIDER_LABELS[provider]}`} /></label>
        {provider === "aws" ? <>
        <label><span>AWS account ID</span><input required inputMode="numeric" pattern="[0-9]{12}" maxLength={12} value={accountId} onChange={(event) => setAccountId(event.target.value)} placeholder="123456789012" /></label>
        <label><span>IAM role name</span><input required pattern="[A-Za-z0-9+=,.@_-]+" maxLength={64} value={awsRoleName} onChange={(event) => setAwsRoleName(event.target.value)} placeholder="DenaliSecurityAuditRole" /><small>Use a unique role name when connecting the same AWS account more than once.</small></label>
        <label><span>Partition</span><select value={partition} onChange={(event) => setPartition(event.target.value as AwsConnectionCreate["partition"])}><option value="aws">Commercial AWS</option><option value="aws-us-gov">AWS GovCloud</option><option value="aws-cn">AWS China</option></select></label>
        <label><span>Preferred CloudFormation stack location</span><input required value={deploymentRegion} onChange={(event) => setDeploymentRegion(event.target.value)} placeholder="us-east-1" /><small>{coverageMode === "selected-resource" ? "Must equal the selected Lambda ARN Region; no other Region is queried." : "This plans where the stack is managed; it does not limit inventory coverage."}</small></label>
        <label><span>Inventory region coverage</span><select value={coverageMode} onChange={(event) => { const next = event.target.value as AwsConnectionCreate["coverage_mode"]; setCoverageMode(next); if (next === "selected-resource") setScopes(["aws.code_to_cloud"]); else if (coverageMode === "selected-resource") setScopes(connectionScopes("aws").map((scope) => scope.id)); }}><option value="automatic">All enabled regions (recommended)</option><option value="selected">Selected regions only</option><option value="selected-resource">One exact Zip Lambda · partial account coverage</option></select><small>{coverageMode === "selected-resource" ? "Read only this function's configuration and tags and its execution-role inline policies. No discovery, code download, logs or invocation." : "Automatic mode rediscovers enabled and opted-in regions on every validation."}</small></label>
        {coverageMode === "selected" && <label><span>Selected inventory regions</span><input required value={regions} onChange={(event) => setRegions(event.target.value)} placeholder="us-east-1, us-west-2" /><small>Coverage outside this explicit allowlist will be reported as excluded.</small></label>}
        {coverageMode === "selected-resource" && <>
          <label><span>Exact Zip Lambda ARN</span><input required maxLength={300} value={selectedFunctionArn} onChange={(event) => setSelectedFunctionArn(event.target.value)} placeholder="arn:aws:lambda:us-east-1:123456789012:function:approved-function" /><small>Unqualified ARN only; aliases, versions, wildcards and multiple targets are rejected.</small></label>
          <label><span>Exact Lambda execution-role ARN</span><input required maxLength={300} value={selectedExecutionRoleArn} onChange={(event) => setSelectedExecutionRoleArn(event.target.value)} placeholder="arn:aws:iam::123456789012:role/approved-execution-role" /><small>The selected function must return this role. Create a separate reader role; do not reuse the execution role.</small></label>
          <label><span>Approved expected Bedrock model ID or ARN</span><input required maxLength={300} value={selectedModelId} onChange={(event) => setSelectedModelId(event.target.value)} placeholder="Enter the approved model identifier" /><small>The function's model-ID metadata must match exactly. Account-wide inventory and enabled Regions remain unassessed.</small></label>
        </>}</> : provider === "azure" ? <>
        <label><span>Microsoft Entra tenant ID</span><input required pattern="[0-9a-fA-F-]{36}" maxLength={36} value={azureTenantId} onChange={(event) => setAzureTenantId(event.target.value)} placeholder="00000000-0000-0000-0000-000000000000" /><small>Use a native or invited guest administrator account in this exact tenant. Azure setup also requires at least one enabled subscription visible to that account.</small></label>
        <label><span>Resource location coverage</span><input value="All locations in selected subscriptions" disabled /><small>Azure Resource Graph queries are subscription-wide; no single region limits coverage.</small></label></> : provider === "azure_repos" ? <>
        <label><span>Microsoft Entra tenant ID</span><input required pattern="[0-9a-fA-F-]{36}" maxLength={36} value={azureReposTenantId} onChange={(event) => setAzureReposTenantId(event.target.value)} placeholder="00000000-0000-0000-0000-000000000000" /><small>The directory that owns the Azure DevOps organization.</small></label>
        <label><span>Azure DevOps organization</span><input required pattern="[A-Za-z0-9][A-Za-z0-9-]{0,49}" maxLength={50} value={azureReposOrganization} onChange={(event) => setAzureReposOrganization(event.target.value)} placeholder="contoso" /><small>The name in dev.azure.com/contoso. Repository selection follows Microsoft sign-in.</small></label></> : provider === "entra" ? <>
        <label><span>Microsoft Entra tenant ID</span><input required pattern="[0-9a-fA-F-]{36}" maxLength={36} value={entraTenantId} onChange={(event) => setEntraTenantId(event.target.value)} placeholder="00000000-0000-0000-0000-000000000000" /><small>Sign in with a Global Administrator who is a native or invited guest user in this exact directory. A personal account outside the tenant cannot grant consent.</small></label>
        <label><span>Directory boundary</span><input value="Exact tenant, all selected Graph planes" disabled /><small>Denali requests application-only read access. No delegated user session is retained.</small></label></> : provider === "gcp" ? <>
        <label><span>Project selection</span><input value="Choose in Google Cloud Shell" disabled /><small>Cloud Shell enumerates active projects visible to your signed-in Google identity and lets you choose.</small></label>
        <label><span>Resource location coverage</span><input value="All locations in selected projects" disabled /><small>Cloud Asset Inventory queries are project-wide; no preferred region limits coverage.</small></label></> : provider === "google_workspace" ? <>
        <label><span>Delegated Workspace administrator</span><input required type="email" maxLength={320} value={workspaceAdminEmail} onChange={(event) => setWorkspaceAdminEmail(event.target.value)} placeholder="admin@example.com" /><small>Use a super-admin account in the Workspace domain. Denali impersonates it only for the disclosed Admin Reports read scope.</small></label>
        <label><span>Evidence boundary</span><input value="Gemini and OAuth audit events · maximum 180 days" disabled /><small>Successful empty reports are zero; missing permissions or unavailable reports remain unknown.</small></label></> : <>
        <label><span>Repository selection</span><input value="Choose in GitHub" disabled /><small>GitHub’s installation page lets you select repositories in one user or organization account.</small></label>
        <label><span>Token boundary</span><input value="One exact repository per short-lived token" disabled /><small>Denali records immutable repository IDs and does not silently include repositories added later.</small></label></>}
      </div>
      </fieldset>
      <EvidenceScopePicker label={provider === "entra" ? "Required Entra evidence bundle" : provider === "google_workspace" ? "Required Workspace evidence bundle" : "Declared collection planes"} scopes={nativeEvidenceOptions.map((scope) => scope.id)} options={nativeEvidenceOptions} selected={scopes} onChange={setScopes} disabled={creating} requiredScopes={provider === "entra" || provider === "google_workspace" || (provider === "aws" && coverageMode === "selected-resource") ? nativeEvidenceOptions.map((scope) => scope.id) : []} />
      {creating && <div className="connection-submit-status" id="connection-submit-status" role="status" aria-live="polite"><RefreshCw className="spin" aria-hidden="true" /><span><strong>Creating the {CONNECTION_PROVIDER_LABELS[provider]} onboarding plan…</strong><small>Your entries are locked while Denali creates the tenant-scoped connection.</small></span></div>}
      {busy === "create" && !creating && <div className="connection-submit-status" role="status" aria-live="polite"><RefreshCw className="spin" aria-hidden="true" /><span><strong>A previous setup request is finishing…</strong><small>You can review this form. Wait for the previous request to finish before creating another plan.</small></span></div>}
      <div className="connection-form-actions"><button type="button" disabled={creating} onClick={() => { setNativeRequested(false); closeSetup(); }}>Cancel</button><button className="primary-action" type="submit" aria-describedby={creating ? "connection-submit-status" : undefined} disabled={creating || busy !== null || scopes.length === 0}>{creating && <RefreshCw className="spin" aria-hidden="true" />}{creating ? "Creating onboarding plan…" : "Create onboarding plan"}</button></div>
    </form>}
    </ConnectionOnboardingWizard>}
    {!setupOpen && <div className="connections-layout">
      <section className="panel connection-list-panel">
        <PanelHeader eyebrow="SOURCES" title={`${connections.length} connection${connections.length === 1 ? "" : "s"}`} />
        <div className="connection-list">{connections.map((connection) => <button key={connection.id} className={selected?.id === connection.id ? "active" : ""} onClick={() => onSelect(connection.id)}><ConnectionProviderIcon provider={connection.provider} /><span><strong>{connection.display_name}</strong><small>{connection.provider === "aws" ? `${connection.configuration.account_id} · ${(connection.configuration.coverage_mode ?? "automatic") === "automatic" ? "all enabled regions" : (connection.configuration.regions ?? []).join(", ")}` : connection.provider === "azure" ? `${connection.configuration.tenant_id} · ${connection.configuration.subscriptions?.length ?? 0} selected subscriptions` : connection.provider === "azure_repos" ? `${connection.configuration.organization} · ${connection.configuration.repositories?.length ?? 0} exact repositories` : connection.provider === "entra" ? `${connection.configuration.tenant_id} · tenant-wide Graph read` : connection.provider === "gcp" ? `${connection.configuration.projects?.length ?? 0} selected projects` : connection.provider === "google_workspace" ? `${connection.configuration.domain} · domain-wide audit read` : `${connection.configuration.account_login ?? "not installed"} · ${connection.configuration.repositories?.length ?? 0} exact repositories`}</small></span><ConnectionHealth connection={connection} /></button>)}{connections.length === 0 && <div className="empty-state"><CloudCog /><strong>No connections configured</strong><span>Create a cloud, directory, workspace, or source-repository connection to begin.</span></div>}</div>
      </section>
      {selected && <div className={`connection-detail-stack ${canWrite ? "" : "read-only-detail"}`} data-connector-focus="detail" tabIndex={-1} role="region" aria-label="Connection details">
        {!canWrite && <p className="connector-read-only-note">{temporaryReadOnly ? "Connection changes are paused while the update is verified." : "Read-only access. Organization administrators manage setup and run connection actions."}</p>}
        <ConnectionActionContext.Provider value={canWrite}>
        <fieldset className="connection-detail-access" aria-label="Connection evidence and actions">
        <ConnectionJourney connection={selected} />
        {canWrite && selected.credential_reference.type.startsWith("platform_shared_") && <button data-connector-focus="manage" className="secondary-action" onClick={() => { setNativeRequested(false); setWizardPhase("grant"); navigation.update({ new: "1", provider: selected.provider, manage: selected.id, onboarding: null }); }}>Manage access and selected resources</button>}
        <ConnectionDetail connection={selected} busy={busy} navigation={navigation} azureLaunch={azureLaunches[selected.id]} azureCompletionCode={azureCompletionCode[selected.id] ?? ""} onAzureCompletionCode={(value) => setAzureCompletionCode((current) => ({ ...current, [selected.id]: value }))} onPrepareAzure={() => void prepareAzureSetup(selected)} onCompleteAzure={() => void completeAzureSetup(selected)} onCollectAzure={() => void collectAzureDeployments(selected)} onPrepareAzureRepos={() => void prepareAzureReposSetup(selected)} onCompleteAzureRepos={(repositoryIds) => void completeAzureReposSetup(selected, repositoryIds)} onCollectAzureRepos={() => void collectAzureReposSource(selected)} onPrepareEntra={() => void prepareEntraSetup(selected)} onCollectEntra={() => void collectEntraEvidence(selected)} onCompleteGoogleWorkspace={() => void completeGoogleWorkspaceSetup(selected)} onCollectGoogleWorkspace={() => void collectGoogleWorkspaceEvidence(selected)} gcpLaunch={gcpLaunches[selected.id]} gcpCompletionCode={gcpCompletionCode[selected.id] ?? ""} onGcpCompletionCode={(value) => setGcpCompletionCode((current) => ({ ...current, [selected.id]: value }))} onPrepareGcp={() => void prepareGcpSetup(selected)} onCompleteGcp={() => void completeGcpSetup(selected)} onCollectGcp={() => void collectGcpDeployments(selected)} onCollectAws={() => void collectAwsDeployments(selected)} onPrepareGitHub={() => void prepareGitHubSetup(selected)} onCollectGitHub={(retryOf) => void collectGitHubSource(selected, retryOf)} onLaunch={() => void launchConnection(selected)} onDownload={() => void downloadCloudFormation(selected)} onValidate={() => void validateConnection(selected)} onDisable={() => void disableConnection(selected)} onDelete={() => void deleteConnection(selected)} />
        </fieldset>
        </ConnectionActionContext.Provider>
      </div>}
    </div>}
  </div>;
}

function ConnectionBackgroundStatus({
  operations,
  pollingError,
  onOpen,
}: {
  operations: RunningConnectionOperation[];
  pollingError: string | null;
  onOpen: (connectionId: string) => void;
}) {
  const operationCount = operations.length;
  return <aside className={`connection-background-status${pollingError ? " delayed" : ""}`} role="status" aria-live="polite">
    <div className="connection-background-heading">
      <span><RefreshCw className="spin" aria-hidden="true" /></span>
      <div>
        <strong>{pollingError ? "Connection status refresh delayed" : `${operationCount} connection ${operationCount === 1 ? "operation" : "operations"} running`}</strong>
        <small>{pollingError ? "Denali will retry automatically. The backend operation continues safely." : "Background work continues while you navigate. Status refreshes every 2 seconds."}</small>
      </div>
    </div>
    {pollingError && <p>Last refresh failed: {pollingError}</p>}
    {operations.length > 0 && <div className="connection-background-operations">
      {operations.map(({ connection, progress }) => <button type="button" key={connection.id} onClick={() => onOpen(connection.id)}>
        <ConnectionProviderIcon provider={connection.provider} />
        <span>
          <strong>{connection.display_name}</strong>
          <small>{progress.title}</small>
        </span>
        <span className="connection-background-phase"><RefreshCw className="spin" aria-hidden="true" />{progress.phase === "collecting" ? "Collecting" : progress.phase === "validating" ? "Validating" : "Preparing"}</span>
        <ChevronRight aria-hidden="true" />
      </button>)}
    </div>}
  </aside>;
}

function ConnectionHealth({ connection, state }: { connection?: Connection; state?: Connection["health_state"] }) {
  if (!connection) {
    const rawState = state ?? "unknown";
    const Icon = rawState === "healthy" ? CircleCheck : rawState === "partial" || rawState === "unknown" ? CircleHelp : CircleAlert;
    return <span className={`connection-health ${rawState}`}><Icon />{titleCase(rawState)}</span>;
  }
  if (connection.lifecycle_state === "disabled") return <span className="connection-health disabled"><CircleHelp />Disabled</span>;
  if (connection.platform_availability === "disabled") return <span className="connection-health unhealthy"><CircleAlert />Organization access disabled</span>;
  if (connection.platform_status_freshness === "unavailable") return <span className="connection-health unknown"><CircleHelp />Access status unavailable</span>;
  if (connection.platform_availability && !["ready", "not_applicable"].includes(connection.platform_availability)) return <span className="connection-health partial"><CircleAlert />Access needs attention</span>;
  if (connection.validation_state === "running") return <span className="connection-health unknown"><RefreshCw className="spin" />Validating</span>;
  if (connection.health_state !== "healthy") {
    const Icon = connection.health_state === "partial" || connection.health_state === "unknown" ? CircleHelp : CircleAlert;
    return <span className={`connection-health ${connection.health_state}`}><Icon />{titleCase(connection.health_state)}</span>;
  }
  const collection = connectionCollectionStatus(connection);
  if (collection.running) return <span className="connection-health unknown"><RefreshCw className="spin" />Collecting</span>;
  if (collection.attention) return <span className="connection-health partial"><CircleAlert />Needs attention</span>;
  if (!collection.complete) return <span className="connection-health unknown"><CircleHelp />Collection needed</span>;
  return <span className="connection-health healthy"><CircleCheck />Ready</span>;
}

function ConnectionOperationStatus({ connection, busy }: { connection: Connection; busy: string | null }) {
  const progress = getConnectionProgress(connection, busy);
  if (!progress) return null;

  return <section className={`connection-operation-status ${progress.phase}`} role="status" aria-live="polite" aria-atomic="true">
    <span className="connection-operation-icon"><RefreshCw className="spin" aria-hidden="true" /></span>
    <div className="connection-operation-copy">
      <span>{progress.eyebrow}</span>
      <strong>{progress.title}</strong>
      <small>{progress.detail}</small>
      <ol aria-label="Connection progress">
        {progress.steps.map((step) => <li key={step.label} className={step.state} aria-current={step.state === "current" ? "step" : undefined}>
          <ConnectionOperationStepIcon state={step.state} />
          <span>{step.label}</span>
        </li>)}
      </ol>
    </div>
  </section>;
}

function ConnectionOperationStepIcon({ state }: { state: ConnectionProgressStepState }) {
  if (state === "complete") return <CircleCheck aria-hidden="true" />;
  if (state === "attention") return <CircleAlert aria-hidden="true" />;
  if (state === "current") return <RefreshCw className="spin" aria-hidden="true" />;
  return <CircleHelp aria-hidden="true" />;
}

function CopyableSetupValue({ value, ariaLabel, copyLabel, copiedMessage, placeholder, disabled = false }: { value: string; ariaLabel: string; copyLabel: string; copiedMessage: string; placeholder?: string; disabled?: boolean }) {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "error">("idle");
  useEffect(() => setCopyState("idle"), [value]);
  useEffect(() => {
    if (copyState === "idle") return;
    const timeout = window.setTimeout(() => setCopyState("idle"), 3000);
    return () => window.clearTimeout(timeout);
  }, [copyState]);
  async function copyValue() {
    try {
      await navigator.clipboard.writeText(value);
      setCopyState("copied");
    } catch {
      setCopyState("error");
    }
  }
  return <div className="connection-copy-control">
    <div className="connection-command-field">
      <textarea aria-label={ariaLabel} readOnly disabled={disabled} spellCheck={false} value={value} placeholder={placeholder} onFocus={(event) => event.currentTarget.select()} />
      <button className={`connection-copy-button ${copyState}`} type="button" disabled={disabled || !value} onClick={copyValue}>{copyState === "copied" ? <Check /> : <Copy />}{copyState === "copied" ? "Copied" : copyLabel}</button>
    </div>
    <div className={`connection-copy-feedback ${copyState}`} role="status" aria-live="polite">
      {copyState === "copied" && <><CircleCheck />{copiedMessage}</>}
      {copyState === "error" && <><CircleAlert />Copy failed. Select the value and copy it manually.</>}
    </div>
  </div>;
}

function ConnectionValidationCoverage({ connection }: { connection: Connection }) {
  const validation = connection.last_validation;
  return <div className="connection-section" aria-label="Connection validation results"><h4>Validation coverage</h4>{validation ? <>
    <div className={`validation-summary ${validation.health_state}`}><strong>{validation.summary}</strong><small>Checked <time dateTime={validation.completed_at}>{formatTime(validation.completed_at)}</time>{validation.account_id_observed && ` · observed identity ${validation.account_id_observed}`}</small></div>
    <div className="validation-grid">{validation.results.map((result, index) => <div key={`${result.scope}:${result.plane}:${index}`} className={result.state}>
      <span>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{result.label}</strong><small>{result.subscription_name || result.repository_full_name || result.project_name || result.domain || result.tenant_id || result.region || result.scope} · {titleCase(result.plane)} · {result.state}</small><p>{result.detail}</p></div>
    </div>)}</div>
  </> : <div className="connection-unknown"><CircleHelp /><span><strong>Not validated</strong><small>No access conclusion is available until Denali verifies the selected evidence planes.</small></span></div>}</div>;
}

function ConnectionCollectionResults({ connection }: { connection: Connection }) {
  return <div className="connection-section" aria-label="Connection collection results"><h4>Collection results</h4><p>Access validation and evidence collection are separate. Results apply only to the selected evidence planes, not complete account or tenant coverage.</p>{selectedCollectionKinds(connection).map((kind) => {
    const result = collectionResult(connection, kind);
    const running = connection[`${kind}_collection_state`] === "running";
    const exactResource = kind === "deployment" && connection.configuration.coverage_mode === "selected-resource";
    const label = kind === "runtime" ? `${connection.provider === "aws" ? "AgentCore" : "Foundry"} runtime activity` : kind === "deployment" ? exactResource ? "Selected-resource evidence" : "Deployment evidence" : kind === "evidence" ? "Audit evidence" : "Repository source evidence";
    return <section key={kind} aria-label={`${label} collection result`}>
      <h5>{label}</h5>
      {running && <p>{result ? "Collection in progress. The result below is from the previous run." : "Collection in progress; no result has been recorded yet."}</p>}
      {result ? <><p>Latest result: {titleCase(result.state)} · finished <time dateTime={result.completed_at}>{formatTime(result.completed_at)}</time></p>
        {"region_count" in result && (exactResource ? <p>Selected-resource coverage: {result.resource_coverage_state ?? result.state}. Account inventory: not assessed.</p> : <p>{result.region_count} Regions · {result.partial_count} partial · {result.failed_count} failed</p>)}
        {"subscription_count" in result && <p>{result.subscription_count} subscriptions · {result.partial_count} partial · {result.failed_count} failed</p>}
        {"project_count" in result && <p>{result.project_count} projects · {result.partial_count} partial · {result.failed_count} failed</p>}
        {"repository_count" in result && <p>{result.repository_count} repositories · {result.partial_count} partial · {result.failed_count} failed</p>}
        {"activities" in result && <p>{result.activities} activity events{(result.partial_regions ?? result.partial_subscriptions) !== undefined && ` · ${result.partial_regions ?? result.partial_subscriptions} partial boundaries`}{(result.failed_regions ?? result.failed_subscriptions) !== undefined && ` · ${result.failed_regions ?? result.failed_subscriptions} failed boundaries`} · metadata only</p>}
        {"activity_events" in result && <p>{result.activity_events} activity events{result.coverage_complete !== undefined && ` · ${result.coverage_complete} complete planes`}{result.coverage_partial !== undefined && ` · ${result.coverage_partial} partial planes`}{result.coverage_failed !== undefined && ` · ${result.coverage_failed} failed planes`}</p>}
        {result.detail && <p>{result.detail}</p>}
      </> : !running && <p>No collection result recorded for this plane.</p>}
    </section>;
  })}</div>;
}

// Inspection controls stay usable for members; only provider/setup mutations inherit this boundary.
const ConnectionActionContext = createContext(false);

function ConnectionActionButton({ disabled, ...props }: ComponentProps<"button">) {
  const canWrite = useContext(ConnectionActionContext);
  return <button {...props} disabled={!canWrite || disabled} />;
}

function ConnectionSetupLink(props: ComponentProps<"a">) {
  const canWrite = useContext(ConnectionActionContext);
  return canWrite ? <a {...props} /> : null;
}

function ConnectionDetail({ connection, busy, navigation, azureLaunch, azureCompletionCode, onAzureCompletionCode, onPrepareAzure, onCompleteAzure, onCollectAzure, onPrepareAzureRepos, onCompleteAzureRepos, onCollectAzureRepos, onPrepareEntra, onCollectEntra, onCompleteGoogleWorkspace, onCollectGoogleWorkspace, gcpLaunch, gcpCompletionCode, onGcpCompletionCode, onPrepareGcp, onCompleteGcp, onCollectGcp, onCollectAws, onPrepareGitHub, onCollectGitHub, onLaunch, onDownload, onValidate, onDisable, onDelete }: { connection: Connection; busy: string | null; navigation: FilterNavigation; azureLaunch?: AzureSetupLaunch; azureCompletionCode: string; onAzureCompletionCode: (value: string) => void; onPrepareAzure: () => void; onCompleteAzure: () => void; onCollectAzure: () => void; onPrepareAzureRepos: () => void; onCompleteAzureRepos: (repositoryIds: string[]) => void; onCollectAzureRepos: () => void; onPrepareEntra: () => void; onCollectEntra: () => void; onCompleteGoogleWorkspace: () => void; onCollectGoogleWorkspace: () => void; gcpLaunch?: GcpSetupLaunch; gcpCompletionCode: string; onGcpCompletionCode: (value: string) => void; onPrepareGcp: () => void; onCompleteGcp: () => void; onCollectGcp: () => void; onCollectAws: () => void; onPrepareGitHub: () => void; onCollectGitHub: (retryOf?: string) => void; onLaunch: () => void; onDownload: () => void; onValidate: () => void; onDisable: () => void; onDelete: () => void }) {
  if (connection.credential_reference.type === "platform_shared_azure" || connection.credential_reference.type === "platform_shared_entra") return <section className="panel connection-detail" aria-label="Platform shared Microsoft connection">
    <div className="connection-detail-head"><div><span>SHARED {connection.provider.toUpperCase()}</span><h3>{connection.display_name}</h3><code>Platform connection {connection.credential_reference.platform_connection_id}</code></div><ConnectionHealth connection={connection} /></div>
    <p>Platform owns Microsoft consent and access. Denali reads bounded metadata through its existing evidence pipeline.</p>
    <p>Tenant {connection.configuration.tenant_id} · {connection.declared_scopes.join(", ")}. Activity collection covers the latest {connection.provider === "entra" ? "7 days" : "24 hours"}.</p>
    {connection.lifecycle_state === "active" && <div className="connection-launch-actions"><ConnectionActionButton disabled={busy !== null || !connectionActionAvailable(connection, "validate")} onClick={onValidate}>Validate metadata access</ConnectionActionButton><ConnectionActionButton disabled={busy !== null || !connectionActionAvailable(connection, "collect")} onClick={connection.provider === "azure" ? onCollectAzure : onCollectEntra}>Collect Microsoft evidence</ConnectionActionButton><ConnectionActionButton disabled={busy !== null} onClick={onDisable}>Disconnect from Denali</ConnectionActionButton></div>}
    {connection.lifecycle_state === "disabled" && <ConnectionActionButton disabled={busy !== null} onClick={onDelete}>Delete Denali configuration</ConnectionActionButton>}
    <ConnectionValidationCoverage connection={connection} />
    <ConnectionCollectionResults connection={connection} />
    <p>Validation and collection use durable jobs. Global disconnect belongs to Platform; removing Denali configuration does not revoke Microsoft consent, Azure Reader assignments, or collected evidence.</p>
  </section>;
  if (connection.credential_reference.type === "platform_shared_gcp") return <section className="panel connection-detail" aria-label="Platform shared Google Cloud connection">
    <div className="connection-detail-head"><div><span>SHARED GOOGLE CLOUD</span><h3>{connection.display_name}</h3><code>Platform connection {connection.credential_reference.platform_connection_id}</code></div><ConnectionHealth connection={connection} /></div>
    <p>Platform holds the keyless principal and selected project grants. Denali receives only bounded metadata reads; no Google token or service-account key. Existing Denali-managed Google Cloud connections are separate.</p>
    <p>{connection.configuration.projects?.map((project) => `${project.id} (${project.number})`).join(" · ")}</p>
    {connection.lifecycle_state === "active" && <div className="connection-launch-actions"><ConnectionActionButton disabled={busy !== null || !connectionActionAvailable(connection, "validate")} onClick={onValidate}>Validate metadata access</ConnectionActionButton><ConnectionActionButton disabled={busy !== null || !connectionActionAvailable(connection, "collect")} onClick={onCollectGcp}>Collect Google Cloud evidence</ConnectionActionButton><ConnectionActionButton disabled={busy !== null} onClick={onDisable}>Disconnect from Denali</ConnectionActionButton></div>}
    {connection.lifecycle_state === "disabled" && <ConnectionActionButton disabled={busy !== null} onClick={onDelete}>Delete Denali configuration</ConnectionActionButton>}
    <ConnectionValidationCoverage connection={connection} />
    <ConnectionCollectionResults connection={connection} />
    <p>Validation and collection use existing durable jobs. Global disconnect is managed separately in Platform; deleting configuration does not remove customer IAM bindings or collected evidence.</p>
  </section>;
  if (connection.provider === "azure") return <AzureConnectionDetail connection={connection} busy={busy} launch={azureLaunch} completionCode={azureCompletionCode} onCompletionCode={onAzureCompletionCode} onPrepare={onPrepareAzure} onComplete={onCompleteAzure} onCollect={onCollectAzure} onValidate={onValidate} onDisable={onDisable} onDelete={onDelete} />;
  if (connection.provider === "entra") return <EntraConnectionDetail connection={connection} busy={busy} onPrepare={onPrepareEntra} onCollect={onCollectEntra} onValidate={onValidate} onDisable={onDisable} onDelete={onDelete} />;
  if (connection.credential_reference.type === "platform_shared_google_workspace") return <SharedGoogleWorkspaceConnectionDetail connection={connection} busy={busy} onCollect={onCollectGoogleWorkspace} onValidate={onValidate} onDisable={onDisable} onDelete={onDelete} />;
  if (connection.provider === "google_workspace") return <GoogleWorkspaceConnectionDetail connection={connection} busy={busy} onComplete={onCompleteGoogleWorkspace} onCollect={onCollectGoogleWorkspace} onValidate={onValidate} onDisable={onDisable} onDelete={onDelete} />;
  if (connection.provider === "gcp") return <GcpConnectionDetail connection={connection} busy={busy} launch={gcpLaunch} completionCode={gcpCompletionCode} onCompletionCode={onGcpCompletionCode} onPrepare={onPrepareGcp} onComplete={onCompleteGcp} onCollect={onCollectGcp} onValidate={onValidate} onDisable={onDisable} onDelete={onDelete} />;
  if (connection.provider === "github") return <GitHubConnectionDetail connection={connection} busy={busy} navigation={navigation} onPrepare={onPrepareGitHub} onCollect={onCollectGitHub} onValidate={onValidate} onDisable={onDisable} onDelete={onDelete} />;
  if (connection.credential_reference.type === "platform_shared_azure_repos") return <section className="panel connection-detail" aria-label="Platform shared Azure Repos connection">
    <div className="connection-detail-head"><div><span>AZURE REPOS</span><h3>{connection.display_name}</h3><small>{connection.configuration.organization} · {connection.configuration.repositories?.length ?? 0} pinned repositories</small></div><ConnectionHealth connection={connection} /></div>
    <p>Platform manages Microsoft authorization. Denali retains the exact saved repository identities; new or renamed repositories require a separate review and replacement attachment.</p>
    <ul>{connection.configuration.repositories?.map((repo) => <li key={String(repo.id)}>{repo.full_name}</li>)}</ul>
    {connection.lifecycle_state === "active" && <div className="connection-launch-actions"><ConnectionActionButton disabled={busy !== null || !connectionActionAvailable(connection, "validate")} onClick={onValidate}>Verify repository access</ConnectionActionButton><ConnectionActionButton disabled={busy !== null || !connectionActionAvailable(connection, "collect")} onClick={onCollectAzureRepos}>Collect source evidence</ConnectionActionButton><ConnectionActionButton disabled={busy !== null} onClick={onDisable}>Disconnect from Denali</ConnectionActionButton></div>}
    {connection.lifecycle_state === "disabled" && <ConnectionActionButton disabled={busy !== null} onClick={onDelete}>Delete Denali configuration</ConnectionActionButton>}
    <ConnectionValidationCoverage connection={connection} />
    <ConnectionCollectionResults connection={connection} />
    <p>Disconnecting here affects only Denali. Organization-wide access is managed separately. Previously collected evidence remains.</p>
  </section>;
  if (connection.provider === "azure_repos") return <AzureReposConnectionDetail connection={connection} busy={busy} onPrepare={onPrepareAzureRepos} onComplete={onCompleteAzureRepos} onCollect={onCollectAzureRepos} onValidate={onValidate} onDisable={onDisable} onDelete={onDelete} />;
  if (connection.credential_reference.type === "platform_shared_aws") {
    const validating = connection.validation_state === "running" || busy === `validate:${connection.id}`;
    const collecting = connectionCollectionStatus(connection).running || busy === `collect-aws:${connection.id}`;
    return <section className="panel connection-detail" aria-label="Platform shared AWS connection">
      <div className="connection-detail-head"><div><span>PLATFORM SHARED AWS</span><h3>{connection.display_name}</h3><small>Account {connection.configuration.account_id} · {(connection.configuration.regions ?? []).join(", ")} · {connection.declared_scopes.join(", ")}</small></div><ConnectionHealth connection={connection} /></div>
      <p>The read-only role is managed by the shared platform. Denali requests a fresh, scope-limited lease for validation and collection; it does not hold the role trust or AWS keys.</p>
      <div className="connection-launch-actions">
        {connection.lifecycle_state === "active" && <ConnectionActionButton className="primary-action" disabled={validating || collecting || !connectionActionAvailable(connection, "validate")} onClick={onValidate}>{validating ? "Validating…" : "Validate in Denali"}</ConnectionActionButton>}
        {connection.lifecycle_state === "active" && <ConnectionActionButton className="primary-action" disabled={validating || collecting || !connectionActionAvailable(connection, "collect")} onClick={onCollectAws}>{collecting ? "Collecting…" : "Collect AWS evidence"}</ConnectionActionButton>}
      </div>
      <ConnectionValidationCoverage connection={connection} />
      <ConnectionCollectionResults connection={connection} />
      <p>Connection health proves read access only. Collection creates separate evidence and coverage records.</p>
      <div className="connection-safeguards"><div><strong>Denali use of this connection</strong><span>Disabling here stops Denali collection. Global disconnect remains in the shared platform and may leave already issued sessions valid for up to 15 minutes.</span></div>{connection.lifecycle_state === "active" ? <ConnectionActionButton disabled={busy === `disable:${connection.id}`} onClick={onDisable}><Power /> Disconnect from Denali</ConnectionActionButton> : <ConnectionActionButton className="danger-action" disabled={busy === `delete:${connection.id}`} onClick={onDelete}><Trash2 /> Delete Denali configuration</ConnectionActionButton>}</div>
    </section>;
  }
  const validation = connection.last_validation;
  const awsCredential = connection.credential_reference.type === "aws_assume_role" ? connection.credential_reference : null;
  const launching = busy === `launch:${connection.id}`;
  const validating = connection.validation_state === "running" || busy === `validate:${connection.id}` || launching;
  const validatedRole = validation?.credential_state === "passed";
  const waitingForAwsRole = !validatedRole && validating;
  const collecting = connection.deployment_collection_state === "running"
    || connection.runtime_collection_state === "running"
    || busy === `collect-aws:${connection.id}`;
  const collection = connection.last_deployment_collection && "region_count" in connection.last_deployment_collection ? connection.last_deployment_collection : null;
  const runtimeCollection = connection.last_runtime_collection;
  const runtimeScopeSelected = connection.declared_scopes.includes("aws.agent_runtime_activity");
  const deploymentScopeSelected = connection.declared_scopes.some((scope) => scope !== "aws.agent_runtime_activity");
  const collectionScopeSelected = deploymentScopeSelected || runtimeScopeSelected;
  const collectionStatus = connectionCollectionStatus(connection);
  const collectionComplete = collectionStatus.complete;
  const collectionAvailable = collectionStatus.hasResults;
  const exactResource = connection.configuration.coverage_mode === "selected-resource";
  const permissions = [...new Set([...(exactResource ? [] : ["ec2:DescribeRegions"]), ...connection.coverage_plan.flatMap((item) => item.permissions)])].sort();
  const regionDiscovery = validation?.results.find((result) => result.plane === "aws_region_discovery");
  const planeResults = validation?.results.filter((result) => result.plane !== "aws_region_discovery") ?? [];
  const planeSummaries = [...planeResults.reduce((summaries, result) => {
    const current = summaries.get(result.plane) ?? { label: result.label, total: 0, passed: 0, failed: 0, unknown: 0, notApplicable: 0 };
    current.total += 1;
    if (result.state === "passed") current.passed += 1;
    else if (result.state === "failed") current.failed += 1;
    else if (result.state === "not_applicable") current.notApplicable += 1;
    else current.unknown += 1;
    summaries.set(result.plane, current);
    return summaries;
  }, new Map<string, { label: string; total: number; passed: number; failed: number; unknown: number; notApplicable: number }>()).values()];
  const coverageMode = connection.configuration.coverage_mode ?? "automatic";
  return <section className="panel connection-detail">
    <div className="connection-detail-head"><div><span>AMAZON WEB SERVICES</span><h3>{connection.display_name}</h3><code>{awsCredential?.role_arn}</code></div><ConnectionHealth connection={connection} /></div>
    {exactResource && <div className="connection-section"><h4>Exact-resource read boundary</h4><p>Account-wide inventory and enabled Regions are not assessed. The overall connection remains partial even when this resource is verified.</p><div><code>{connection.configuration.selected_resource?.function_arn}</code></div><div><code>{connection.configuration.selected_resource?.execution_role_arn}</code></div><div><code>{connection.configuration.selected_resource?.expected_model_id}</code></div>{collection?.resource_coverage_state && <p>Selected-resource coverage: {collection.resource_coverage_state}. No cloud remediation is authorized by this reader.</p>}</div>}
    {exactResource ? <div className="setup-progress">
      <div className="complete"><span><Check /></span><div><strong>1. Exact read plan created</strong><small>The Lambda ARN, execution role, expected model and single Region are pinned. This Denali-only plan does not alter existing native or shared connections.</small></div></div>
      <div className={validatedRole ? "complete" : "current"}><span>{validatedRole ? <Check /> : "2"}</span><div><strong>2. Review and deploy a separate reader role</strong><small>Inspect the template in AWS before creating a new stack. Do not delete or replace an existing discovery stack. The role grants metadata reads only on the selected Lambda and execution role, with an external-ID trust condition.</small><div className="connection-launch-actions"><ConnectionActionButton className="primary-action" disabled={validating || !connection.setup_capabilities.cloudformation_quick_create} onClick={onLaunch}><ExternalLink />{waitingForAwsRole ? "Waiting for AWS role…" : "Launch in AWS"}</ConnectionActionButton><ConnectionActionButton className="secondary-action" disabled={busy === `download:${connection.id}`} onClick={onDownload}><Download />Download template</ConnectionActionButton></div></div></div>
      <div className={validation ? "attention" : "pending"}><span>3</span><div><strong>3. Verify the selected resource and role</strong><small>STS account and reader identity, exact Zip Lambda ARN, returned execution role and model metadata must match. Each read proof is reported separately; no Regions or other services are discovered.</small>{connection.lifecycle_state === "active" && <ConnectionActionButton className="primary-action" disabled={validating || !connectionActionAvailable(connection, "validate")} onClick={onValidate}><RefreshCw className={validating ? "spin" : undefined} />{validating ? "Validating selected resource…" : validation ? "Validate again" : "Validate connection"}</ConnectionActionButton>}</div></div>
      <div className={collectionAvailable ? "attention" : "pending"}><span>4</span><div><strong>4. Collect selected-resource evidence</strong><small>Persist observed deployment/model/role relationships and reuse Denali's IAM posture evaluation for that exact role. Only approved model-ID metadata is retained from configuration; no code, logs, prompts, responses or invocation are read. Other environment values and arbitrary tags are not retained.</small>{connection.lifecycle_state === "active" && <ConnectionActionButton className="primary-action" disabled={collecting || validating || !validatedRole} onClick={onCollectAws}><CloudCog />{collecting ? "Collecting selected resource…" : collectionAvailable ? "Collect evidence again" : "Collect selected resource"}</ConnectionActionButton>}{collection && <small>Selected-resource result: {collection.resource_coverage_state ?? collection.state} · account inventory: not assessed · finished {formatTime(collection.completed_at)}</small>}</div></div>
    </div> : <>
    <div className="setup-progress">
      <div className="complete"><span><Check /></span><div><strong>1. Connection plan created</strong><small>Account, scopes, role ARN, and {exactResource ? "the exact Lambda, execution role and expected model pins" : coverageMode === "automatic" ? "automatic enabled-region coverage" : "the selected-region boundary"} are recorded.</small></div></div>
      <div className={validatedRole ? "complete" : "current"}><span>{validatedRole ? <Check /> : "2"}</span><div><strong>2. Deploy the CloudFormation stack</strong><small>The stack is managed in {connection.configuration.deployment_region ?? "us-east-1"}; its account-wide IAM role does not restrict inventory to that Region. If this account already has a Denali stack, delete that stack and wait for its role to be removed before launching the replacement. AWS lets you inspect the exact template and permissions before creating it.</small><div className="connection-launch-actions"><ConnectionActionButton className="primary-action" aria-busy={waitingForAwsRole} disabled={validating || !connection.setup_capabilities.cloudformation_quick_create} onClick={onLaunch}>{waitingForAwsRole ? <RefreshCw className="spin" /> : <ExternalLink />}{waitingForAwsRole ? "Waiting for AWS role…" : "Launch in AWS"}</ConnectionActionButton><ConnectionActionButton className="secondary-action" aria-busy={busy === `download:${connection.id}`} disabled={busy === `download:${connection.id}`} onClick={onDownload}>{busy === `download:${connection.id}` ? <RefreshCw className="spin" /> : <Download />}{busy === `download:${connection.id}` ? "Downloading…" : "Download template"}</ConnectionActionButton></div>{waitingForAwsRole && <small className="connection-inline-progress"><RefreshCw className="spin" />CloudFormation may need several minutes. Denali is continuing the role check in the background.</small>}{!connection.setup_capabilities.cloudformation_quick_create && <small className="launch-unavailable">One-click launch requires the Denali onboarding bucket and runtime principal configuration. Manual template download remains available.</small>}{connection.configuration.onboarding?.template_sha256 && connection.configuration.onboarding.published_at && <small className="launch-record">Last launch prepared {formatTime(connection.configuration.onboarding.published_at)} · template {connection.configuration.onboarding.template_sha256.slice(0, 12)}</small>}</div></div>
      <div className={validating ? "current" : validation ? (connection.health_state === "healthy" ? "complete" : "attention") : "pending"}><span>{connection.health_state === "healthy" ? <Check /> : "3"}</span><div><strong>3. Discover Regions and validate every plane</strong><small>Role assumption and account binding run first. Enabled Regions are observed next; each applicable regional plane then succeeds or fails independently.</small>{connection.lifecycle_state === "active" && <ConnectionActionButton className="primary-action" disabled={validating || !connectionActionAvailable(connection, "validate")} onClick={onValidate}><RefreshCw className={validating ? "spin" : undefined} />{validating ? "Validating across AWS…" : validation ? "Validate again" : "Validate connection"}</ConnectionActionButton>}{validating && <small className="validation-progress-note">For a new launch, Denali retries role assumption every 10 seconds for up to 15 minutes while CloudFormation creates the role. If AWS reports a rollback, review the stack Events; the final failure appears here when the validation window ends.</small>}</div></div>
      <div className={collecting ? "current" : collectionAvailable ? (collectionComplete ? "complete" : "attention") : "pending"}><span>{collectionComplete ? <Check /> : "4"}</span><div><strong>4. Collect declared AWS evidence</strong><small>Denali collects the selected Bedrock, AgentCore, activity, logging-configuration, and deployment planes across the declared Region boundary without reading code, prompts, responses, or environment values.</small>{connection.lifecycle_state === "active" && collectionScopeSelected && <ConnectionActionButton className="primary-action" disabled={collecting || validating || !validatedRole} onClick={onCollectAws}><CloudCog className={collecting ? "spin" : undefined} />{collecting ? "Collecting AWS evidence…" : collectionAvailable ? "Collect evidence again" : "Collect AWS evidence"}</ConnectionActionButton>}{!collectionScopeSelected && <small className="launch-unavailable">This connection has no supported AWS evidence scope. Create a new plan and select at least one collection plane.</small>}{collection && <small className="validation-progress-note">{collection.region_count - collection.failed_count - collection.partial_count} complete · {collection.partial_count} partial · {collection.failed_count} failed · finished {formatTime(collection.completed_at)}</small>}{runtimeCollection && <small className="validation-progress-note">AgentCore sensor: {runtimeCollection.activities ?? 0} new spans · {runtimeCollection.partial_regions ?? 0} partial Regions · {runtimeCollection.failed_regions ?? 0} failed Regions · metadata only · finished {formatTime(runtimeCollection.completed_at)}</small>}</div></div>
    </div>
    </>}
    <div className="connection-section"><h4>Validation coverage</h4>{validation ? <><div className={`validation-summary ${validation.health_state}`}><strong>{validation.summary}</strong><small>Checked {formatTime(validation.completed_at)} · observed account {validation.account_id_observed ?? "not established"}</small></div>{regionDiscovery && <div className={`region-discovery ${regionDiscovery.state}`}><span>{regionDiscovery.state === "passed" ? <CircleCheck /> : regionDiscovery.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{coverageMode === "automatic" ? "Automatic enabled-region coverage" : "Selected-region coverage"}</strong><p>{regionDiscovery.detail}</p>{regionDiscovery.discovered_regions && regionDiscovery.discovered_regions.length > 0 && <small>{regionDiscovery.discovered_regions.join(", ")}</small>}{regionDiscovery.excluded_enabled_regions && regionDiscovery.excluded_enabled_regions.length > 0 && <small className="excluded-regions">Outside declared scope: {regionDiscovery.excluded_enabled_regions.join(", ")}</small>}</div></div>}<div className="validation-plane-rollup">{planeSummaries.map((summary) => <div className={summary.failed || summary.unknown ? "attention" : "complete"} key={summary.label}><span>{summary.failed || summary.unknown ? <CircleAlert /> : <CircleCheck />}</span><div><strong>{summary.label}</strong><small>{summary.total} Region checks</small></div><div className="rollup-counts"><b className="passed">{summary.passed} passed</b>{summary.notApplicable > 0 && <b>{summary.notApplicable} not applicable</b>}{summary.failed > 0 && <b className="failed">{summary.failed} failed</b>}{summary.unknown > 0 && <b className="failed">{summary.unknown} unknown</b>}</div></div>)}</div><details className="plane-validation-results"><summary>View all {planeResults.length} raw plane/Region results</summary><div className="validation-grid">{planeResults.map((result) => <div key={`${result.scope}:${result.plane}:${result.region}`} className={result.state}><span>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{result.label}</strong><small>{result.region} · {result.state === "not_applicable" ? "Not applicable" : titleCase(result.plane)}</small><p>{result.detail}</p></div></div>)}</div></details></> : <div className="connection-unknown"><CircleHelp /><span><strong>Not validated</strong><small>No coverage conclusion is available until the stack is deployed and validation runs.</small></span></div>}</div>
    <details className="connection-permissions"><summary>Review {permissions.length} declared permissions</summary><div>{permissions.map((permission) => <code key={permission}>{permission}</code>)}</div><p>{exactResource ? "Each permission is bound to the exact Lambda or execution-role ARN. Attached policies are only inventoried: nonempty or incomplete attached-policy proof is partial and is never expanded with GetPolicy/GetPolicyVersion." : "The downloaded role also includes bounded read-only permissions for future explicit stack scopes. Those custom stack planes are not configured or claimed here."}</p></details>
    <div className="connection-safeguards"><div><strong>Connection lifecycle</strong><span>Disabling prevents further validation. Deleting removes only connection configuration and validation history; collected evidence remains.</span></div>{connection.lifecycle_state === "active" ? <ConnectionActionButton disabled={busy === `disable:${connection.id}`} onClick={onDisable}><Power /> Disable</ConnectionActionButton> : <ConnectionActionButton className="danger-action" disabled={busy === `delete:${connection.id}`} onClick={onDelete}><Trash2 /> Delete configuration</ConnectionActionButton>}</div>
  </section>;
}

function EntraConnectionDetail({ connection, busy, onPrepare, onCollect, onValidate, onDisable, onDelete }: { connection: Connection; busy: string | null; onPrepare: () => void; onCollect: () => void; onValidate: () => void; onDisable: () => void; onDelete: () => void }) {
  const validation = connection.last_validation;
  const setupComplete = connection.configuration.onboarding?.status === "completed";
  const preparing = busy === `launch:${connection.id}`;
  const validating = connection.validation_state === "running" || busy === `validate:${connection.id}`;
  const collecting = connection.evidence_collection_state === "running" || busy === `collect-entra:${connection.id}`;
  const collection = connection.last_evidence_collection;
  const permissions = [...new Set(connection.coverage_plan.flatMap((item) => item.permissions))].sort();
  return <section className="panel connection-detail">
    <div className="connection-detail-head"><div><span>MICROSOFT ENTRA</span><h3>{connection.display_name}</h3><code>Tenant {connection.configuration.tenant_id}</code></div><ConnectionHealth connection={connection} /></div>
    <div className="microsoft-account-guidance"><CircleHelp /><span><strong>Use an administrator from this exact tenant</strong><small>Microsoft will reject a personal or work account that is not a native or invited guest user in tenant {connection.configuration.tenant_id}. Sign in with a Global Administrator of that directory.</small></span></div>
    <div className="setup-progress">
      <div className="complete"><span><Check /></span><div><strong>1. Connection plan created</strong><small>The exact customer tenant and disclosed Microsoft Graph evidence bundle are recorded. No delegated user session, customer secret, or access token is stored.</small></div></div>
      <div className={setupComplete ? "complete" : "current"}><span>{setupComplete ? <Check /> : "2"}</span><div><strong>2. Grant tenant-wide admin consent</strong><small>A Global Administrator reviews and grants Directory.Read.All and AuditLog.Read.All to Denali’s multitenant application. Microsoft returns through a verified, expiring, one-time callback bound to this connection.</small><ConnectionActionButton className="primary-action" aria-busy={preparing} disabled={preparing || !connection.setup_capabilities.entra_admin_consent} onClick={onPrepare}>{preparing ? <RefreshCw className="spin" /> : <ExternalLink />}{preparing ? "Opening Microsoft consent…" : setupComplete ? "Grant consent again" : "Review and grant consent"}</ConnectionActionButton>{!connection.setup_capabilities.entra_admin_consent && <small className="launch-unavailable">Entra onboarding requires Denali’s configured multitenant application and same-origin callback.</small>}</div></div>
      <div className={validation ? (connection.health_state === "healthy" ? "complete" : "attention") : "pending"}><span>{connection.health_state === "healthy" ? <Check /> : "3"}</span><div><strong>3. Validate every Graph plane</strong><small>Denali mints a short-lived application token for this exact tenant and tests each declared read plane independently.</small>{connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton className="primary-action" disabled={validating || !connectionActionAvailable(connection, "validate")} onClick={onValidate}><RefreshCw className={validating ? "spin" : undefined} />{validating ? "Validating Microsoft Entra…" : validation ? "Validate again" : "Validate connection"}</ConnectionActionButton>}</div></div>
      <div className={collection ? (collection.state === "complete" ? "complete" : "attention") : "pending"}><span>{collection?.state === "complete" ? <Check /> : "4"}</span><div><strong>4. Collect AI application evidence</strong><small>Denali inventories catalog-matched enterprise applications, grants, application permissions, bounded sign-in metadata, and application-management audits. Access tokens and raw Graph payloads are not retained.</small>{connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton className="primary-action" disabled={collecting || validating || connection.health_state !== "healthy"} onClick={onCollect}><CloudCog className={collecting ? "spin" : undefined} />{collecting ? "Collecting Entra evidence…" : collection ? "Collect evidence again" : "Collect Entra evidence"}</ConnectionActionButton>}{collection && <small className="validation-progress-note">{collection.matched_ai_applications ?? 0} matched AI applications · {collection.activity_events ?? 0} activity events · {collection.coverage_complete ?? 0} complete planes · finished {formatTime(collection.completed_at)}</small>}</div></div>
    </div>
    <div className="connection-section"><h4>Validation coverage</h4>{validation ? <><div className={`validation-summary ${validation.health_state}`}><strong>{validation.summary}</strong><small>Checked {formatTime(validation.completed_at)} · observed tenant {validation.account_id_observed ?? "not established"}</small></div><div className="validation-grid">{validation.results.map((result) => <div key={`${result.tenant_id}:${result.plane}`} className={result.state}><span>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{result.label}</strong><small>{titleCase(result.plane)} · tenant-wide</small><p>{result.detail}</p></div></div>)}</div></> : <div className="connection-unknown"><CircleHelp /><span><strong>Not validated</strong><small>Grant Microsoft Entra admin consent before validation.</small></span></div>}</div>
    <details className="connection-permissions"><summary>Review {permissions.length || 2} Microsoft Graph application permissions</summary><div>{(permissions.length ? permissions : ["Directory.Read.All", "AuditLog.Read.All"]).map((permission) => <code key={permission}>{permission}</code>)}</div><p>These are application-only read permissions. Denali cannot create users, change applications, grant consent, modify policies, read mail, or remediate the tenant.</p></details>
    <div className="connection-safeguards"><div><strong>Connection lifecycle</strong><span>Disabling prevents further validation and collection. Deleting removes Denali’s connection configuration and validation/job history; revoke the enterprise application consent separately in Microsoft Entra. Previously collected evidence remains.</span></div>{connection.lifecycle_state === "active" ? <ConnectionActionButton disabled={busy === `disable:${connection.id}`} onClick={onDisable}><Power /> Disable</ConnectionActionButton> : <ConnectionActionButton className="danger-action" disabled={busy === `delete:${connection.id}`} onClick={onDelete}><Trash2 /> Delete configuration</ConnectionActionButton>}</div>
  </section>;
}

function SharedGoogleWorkspaceConnectionDetail({ connection, busy, onCollect, onValidate, onDisable, onDelete }: { connection: Connection; busy: string | null; onCollect: () => void; onValidate: () => void; onDisable: () => void; onDelete: () => void }) {
  const credential = connection.credential_reference.type === "platform_shared_google_workspace" ? connection.credential_reference : null;
  const validating = connection.validation_state === "running" || busy === `validate:${connection.id}`;
  const collecting = connection.evidence_collection_state === "running" || busy === `collect-workspace:${connection.id}`;
  const validation = connection.last_validation;
  const collection = connection.last_evidence_collection;
  return <section className="panel connection-detail" aria-label="Platform shared Google Workspace connection">
    <div className="connection-detail-head"><div><span>SHARED GOOGLE WORKSPACE</span><h3>{connection.display_name}</h3><code>Platform connection {credential?.platform_connection_id}</code><small>Customer {connection.configuration.customer_id} · domain {connection.configuration.domain} · delegated administrator {connection.configuration.admin_email}</small></div><ConnectionHealth connection={connection} /></div>
    <p>Platform binds access to this exact Workspace customer and domain. Denali uses that shared connection to read bounded Gemini and OAuth audit metadata, then creates its own inventory, activity, and coverage evidence.</p>
    <div className="connection-launch-actions">
      {connection.lifecycle_state === "active" && <ConnectionActionButton className="primary-action" disabled={busy !== null || validating || collecting || !connectionActionAvailable(connection, "validate")} onClick={onValidate}><RefreshCw className={validating ? "spin" : undefined} />{validating ? "Validating Workspace…" : "Validate in Denali"}</ConnectionActionButton>}
      {connection.lifecycle_state === "active" && <ConnectionActionButton className="primary-action" disabled={busy !== null || validating || collecting || !connectionActionAvailable(connection, "collect")} onClick={onCollect}><CloudCog className={collecting ? "spin" : undefined} />{collecting ? "Collecting Workspace evidence…" : "Collect Workspace evidence"}</ConnectionActionButton>}
    </div>
    <div className="connection-section"><h4>Validation coverage</h4>{validation ? <><div className={`validation-summary ${validation.health_state}`}><strong>{validation.summary}</strong><small>Checked {formatTime(validation.completed_at)}</small></div><div className="validation-grid">{validation.results.map((result) => <div key={`${result.domain}:${result.plane}`} className={result.state}><span>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{result.label}</strong><small>{titleCase(result.plane)} · domain-wide audit</small><p>{result.detail}</p></div></div>)}</div></> : <div className="connection-unknown"><CircleHelp /><span><strong>Denali validation needed</strong><small>Validate both audit planes through the attached shared connection.</small></span></div>}</div>
    {collection && <div className="connection-section"><h4>Workspace collection</h4><p>{collection.matched_ai_applications ?? 0} observed AI applications · {collection.activity_events ?? 0} activity events · {collection.coverage_complete ?? 0} complete planes · finished {formatTime(collection.completed_at)}</p><p>Collection state: {collection.state}. OAuth applications are observations within the bounded audit window.</p></div>}
    <details className="connection-permissions"><summary>Review the shared Workspace authorization</summary><div><code>{connection.configuration.platform_binding?.service_account}</code><code>OAuth client ID {connection.configuration.platform_binding?.oauth_client_id}</code><code>{GOOGLE_WORKSPACE_AUDIT_SCOPE}</code></div><p>Choose Manage access and selected resources to review Workspace authorization. Validation and collection in Denali use durable jobs.</p></details>
    <div className="connection-safeguards"><div><strong>Denali use of this connection</strong><span>Disable stops Denali validation and collection. Delete removes its local configuration and job history. Platform disconnect and Google domain-wide delegation removal are separate administrator actions; collected evidence remains.</span></div>{connection.lifecycle_state === "active" ? <ConnectionActionButton disabled={busy !== null || validating || collecting} onClick={onDisable}><Power /> Disconnect from Denali</ConnectionActionButton> : <ConnectionActionButton className="danger-action" disabled={busy !== null} onClick={onDelete}><Trash2 /> Delete Denali configuration</ConnectionActionButton>}</div>
  </section>;
}

function GoogleWorkspaceConnectionDetail({ connection, busy, onComplete, onCollect, onValidate, onDisable, onDelete }: { connection: Connection; busy: string | null; onComplete: () => void; onCollect: () => void; onValidate: () => void; onDisable: () => void; onDelete: () => void }) {
  const validation = connection.last_validation;
  const setupComplete = connection.configuration.onboarding?.status === "completed";
  const validating = connection.validation_state === "running" || busy === `validate:${connection.id}` || busy === `complete:${connection.id}`;
  const collecting = connection.evidence_collection_state === "running" || busy === `collect-workspace:${connection.id}`;
  const collection = connection.last_evidence_collection;
  const credential = connection.credential_reference.type === "google_workspace_domain_wide_delegation" ? connection.credential_reference : null;
  const auditScope = "https://www.googleapis.com/auth/admin.reports.audit.readonly";
  return <section className="panel connection-detail">
    <div className="connection-detail-head"><div><span>GOOGLE WORKSPACE</span><h3>{connection.display_name}</h3><code>{connection.configuration.domain} · delegated as {connection.configuration.admin_email}</code></div><ConnectionHealth connection={connection} /></div>
    <div className="microsoft-account-guidance"><CircleHelp /><span><strong>A Workspace super administrator must authorize this client once</strong><small>The authorization is domain-wide but limited to one read-only Admin Reports scope. Denali uses short-lived keyless credentials and does not store a Workspace user token or service-account key.</small></span></div>
    <div className="setup-progress">
      <div className="complete"><span><Check /></span><div><strong>1. Connection plan created</strong><small>The Workspace domain, delegated administrator, exact OAuth client ID, and fixed read-only evidence bundle are recorded.</small></div></div>
      <div className={setupComplete ? "complete" : "current"}>
        <span>{setupComplete ? <Check /> : "2"}</span>
        <div>
          <strong>2. Authorize domain-wide delegation</strong>
          <small>Open Google Admin Console → API controls → Domain-wide delegation. Add the client ID and OAuth scope shown below, then return here.</small>
          <div className="connection-setup-actions">
            <div className="connection-launch-actions"><ConnectionSetupLink className="primary-action" href="https://admin.google.com/ac/owl/domainwidedelegation" target="_blank" rel="noreferrer"><ExternalLink />Open Google Admin Console</ConnectionSetupLink></div>
            <div className="connection-setup-card workspace-authorization-card">
              <div className="connection-setup-card-head"><span>Values</span><div><strong>Add these exact authorization values</strong><small>Copy each value into the matching Google Admin Console field.</small></div></div>
              <div className="workspace-copy-item"><strong>OAuth client ID</strong><CopyableSetupValue value={credential?.oauth_client_id ?? ""} placeholder="Operator client ID unavailable" ariaLabel="Google Workspace OAuth client ID" copyLabel="Copy client ID" copiedMessage="Client ID copied to your clipboard." disabled={validating} /></div>
              <div className="workspace-copy-item"><strong>OAuth scope</strong><CopyableSetupValue value={auditScope} ariaLabel="Google Workspace OAuth scope" copyLabel="Copy scope" copiedMessage="OAuth scope copied to your clipboard." disabled={validating} /></div>
              <div className="connection-completion-actions"><small>Authorization can take several minutes to propagate. Denali marks this connection healthy only after both report planes respond.</small><ConnectionActionButton className={`primary-action ${validating ? "is-loading" : ""}`} type="button" aria-busy={validating} disabled={validating || !connection.setup_capabilities.google_workspace_admin_authorization} onClick={onComplete}>{validating && <RefreshCw className="spin" />}{validating ? "Verifying Workspace access…" : setupComplete ? "Verify authorization again" : "I authorized it — verify access"}</ConnectionActionButton></div>
            </div>
          </div>
        </div>
      </div>
      <div className={validation ? (connection.health_state === "healthy" ? "complete" : "attention") : "pending"}><span>{connection.health_state === "healthy" ? <Check /> : "3"}</span><div><strong>3. Validate both audit planes</strong><small>Denali independently calls Gemini in Workspace activity and OAuth token activity. A failure stays visible and is never interpreted as zero.</small>{connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton className="primary-action" disabled={validating || !connectionActionAvailable(connection, "validate")} onClick={onValidate}><RefreshCw className={validating ? "spin" : undefined} />{validating ? "Validating Workspace…" : validation ? "Validate again" : "Validate connection"}</ConnectionActionButton>}</div></div>
      <div className={collection ? (collection.state === "complete" ? "complete" : "attention") : "pending"}><span>{collection?.state === "complete" ? <Check /> : "4"}</span><div><strong>4. Collect Workspace evidence</strong><small>Denali imports bounded Gemini feature-use and catalog-matched OAuth application events, then refreshes AI application inventory and runtime activity.</small>{connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton className="primary-action" disabled={collecting || validating || connection.health_state !== "healthy"} onClick={onCollect}><CloudCog className={collecting ? "spin" : undefined} />{collecting ? "Collecting Workspace evidence…" : collection ? "Collect evidence again" : "Collect Workspace evidence"}</ConnectionActionButton>}{collection && <small className="validation-progress-note">{collection.matched_ai_applications ?? 0} observed AI applications · {collection.activity_events ?? 0} activity events · {collection.coverage_complete ?? 0} complete planes · finished {formatTime(collection.completed_at)}</small>}</div></div>
    </div>
    <div className="connection-section"><h4>Validation coverage</h4>{validation ? <><div className={`validation-summary ${validation.health_state}`}><strong>{validation.summary}</strong><small>Checked {formatTime(validation.completed_at)} · observed domain {validation.account_id_observed ?? "not established"}</small></div><div className="validation-grid">{validation.results.map((result) => <div key={`${result.domain}:${result.plane}`} className={result.state}><span>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{result.label}</strong><small>{titleCase(result.plane)} · domain-wide audit</small><p>{result.detail}</p></div></div>)}</div></> : <div className="connection-unknown"><CircleHelp /><span><strong>Not validated</strong><small>Authorize the client in Google Admin Console, then verify access.</small></span></div>}</div>
    <details className="connection-permissions"><summary>Review the Google Workspace permission</summary><div><code>{auditScope}</code></div><p>This grants read-only Admin Reports access. It cannot read Gmail or Drive content, manage users, revoke OAuth grants, change applications, alter policies, or remediate the domain.</p></details>
    <div className="connection-safeguards"><div><strong>Connection lifecycle</strong><span>Disabling prevents further validation and collection. Deleting removes Denali’s connection configuration and job history; remove the client from Workspace domain-wide delegation separately. Previously collected evidence remains.</span></div>{connection.lifecycle_state === "active" ? <ConnectionActionButton disabled={busy === `disable:${connection.id}`} onClick={onDisable}><Power /> Disable</ConnectionActionButton> : <ConnectionActionButton className="danger-action" disabled={busy === `delete:${connection.id}`} onClick={onDelete}><Trash2 /> Delete configuration</ConnectionActionButton>}</div>
  </section>;
}

function AzureConnectionDetail({ connection, busy, launch, completionCode, onCompletionCode, onPrepare, onComplete, onCollect, onValidate, onDisable, onDelete }: { connection: Connection; busy: string | null; launch?: AzureSetupLaunch; completionCode: string; onCompletionCode: (value: string) => void; onPrepare: () => void; onComplete: () => void; onCollect: () => void; onValidate: () => void; onDisable: () => void; onDelete: () => void }) {
  const canWrite = useContext(ConnectionActionContext);
  const validation = connection.last_validation;
  const subscriptions = connection.configuration.subscriptions ?? [];
  const setupComplete = subscriptions.length > 0;
  const preparing = busy === `launch:${connection.id}`;
  const completing = busy === `complete:${connection.id}`;
  const validating = connection.validation_state === "running" || busy === `validate:${connection.id}` || completing;
  const collectionStatus = connectionCollectionStatus(connection);
  const collecting = collectionStatus.running || busy === `collect-azure:${connection.id}`;
  const collection = connection.last_deployment_collection && "subscription_count" in connection.last_deployment_collection ? connection.last_deployment_collection : null;
  const runtimeCollection = connection.last_runtime_collection;
  const credential = connection.credential_reference.type === "azure_multitenant_app" ? connection.credential_reference : null;
  const permissions = [...new Set(connection.coverage_plan.flatMap((item) => item.permissions))].sort();
  return <section className="panel connection-detail">
    <div className="connection-detail-head"><div><span>MICROSOFT AZURE</span><h3>{connection.display_name}</h3><code>Tenant {connection.configuration.tenant_id}</code></div><ConnectionHealth connection={connection} /></div>
    <div className="microsoft-account-guidance"><CircleHelp /><span><strong>Tenant and subscription administration are required</strong><small>Use an identity in tenant {connection.configuration.tenant_id} that can create its enterprise application, plus Owner or User Access Administrator on every subscription you select. The identity must also be able to see at least one enabled subscription in this tenant.</small></span></div>
    <div className="setup-progress">
      <div className="complete"><span><Check /></span><div><strong>1. Connection plan created</strong><small>Tenant, application ID, scopes, and subscription-selection boundary are recorded. Entra directory access is not included.</small></div></div>
      <div className={setupComplete ? "complete" : "current"}>
        <span>{setupComplete ? <Check /> : "2"}</span>
        <div>
          <strong>2. Create Denali’s tenant identity and select subscriptions</strong>
          <small>The reviewable Cloud Shell script creates—or confirms—Denali’s tenant-local enterprise application, then enumerates enabled subscriptions and assigns Reader only to those you select. It requests no Microsoft Graph permissions and stores no Azure user token.</small>
          {!launch && <ConnectionActionButton className="primary-action" aria-busy={preparing} disabled={preparing || !connection.setup_capabilities.azure_cloud_shell} onClick={onPrepare}>{preparing ? <RefreshCw className="spin" /> : <ExternalLink />}{preparing ? "Preparing Azure setup…" : setupComplete ? "Prepare Azure setup again" : "Prepare Azure setup"}</ConnectionActionButton>}
          {launch && <div className="connection-setup-actions">
            <div className="connection-launch-actions"><ConnectionSetupLink className="primary-action" href={launch.cloud_shell_url} target="_blank" rel="noreferrer"><ExternalLink />1. Open Cloud Shell</ConnectionSetupLink><ConnectionSetupLink className="secondary-action" href={launch.script_url} download><Download />Download script</ConnectionSetupLink></div>
            <small className="connection-setup-guidance">Run the command as a tenant administrator who can create enterprise applications and assign Reader on the selected subscriptions. The script is idempotent if Denali already exists in the tenant.</small>
            <div className="connection-setup-card">
              <div className="connection-setup-card-head"><span>Step 2</span><div><strong>Run the setup command in Cloud Shell</strong><small>Copy the complete command below, then paste and run it in the Cloud Shell tab.</small></div></div>
              <CopyableSetupValue value={launch.setup_command} ariaLabel="Azure Cloud Shell setup command" copyLabel="Copy command" copiedMessage="Command copied to your clipboard." disabled={completing} />
              <small className="connection-setup-note">The command downloads the same reviewable script shown by Download script. Its URL expires at {formatTime(launch.expires_at)}.</small>
            </div>
            <div className="connection-setup-card">
              <div className="connection-setup-card-head"><span>Step 3</span><div><strong>Paste the completion code</strong><small>Cloud Shell prints this code after creating the tenant identity and assigning Reader.</small></div></div>
              <textarea className="connection-completion-code" aria-label="Azure setup completion code" disabled={!canWrite || completing} value={completionCode} onChange={(event) => onCompletionCode(event.target.value)} placeholder="DENALI_SETUP_COMPLETE=…" spellCheck={false} />
              <div className="connection-completion-actions"><small>Denali verifies its tenant-local identity before accepting the selected subscriptions. New Reader assignments can take several minutes to propagate.</small><ConnectionActionButton className={`primary-action ${completing ? "is-loading" : ""}`} type="button" aria-busy={completing} disabled={completing || !completionCode.trim()} onClick={onComplete}>{completing && <RefreshCw className="spin" />}{completing ? "Verifying Azure access…" : "Complete setup and validate"}</ConnectionActionButton></div>
            </div>
          </div>}
          {!connection.setup_capabilities.azure_cloud_shell && <small className="launch-unavailable">Cloud Shell setup requires Denali’s multi-tenant Azure application and private onboarding-script publisher.</small>}
          {setupComplete && <div className="azure-subscriptions"><strong>{subscriptions.length} selected subscription{subscriptions.length === 1 ? "" : "s"}</strong>{subscriptions.map((subscription) => <code key={subscription.id}>{subscription.name} · {subscription.id}</code>)}</div>}
        </div>
      </div>
      <div className={validation ? (connection.health_state === "healthy" ? "complete" : "attention") : "pending"}><span>{connection.health_state === "healthy" ? <Check /> : "3"}</span><div><strong>3. Validate every selected subscription</strong><small>Denali binds the customer tenant and each exact subscription first, then validates every declared subscription-wide plane independently.</small>{connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton className="primary-action" disabled={validating || !connectionActionAvailable(connection, "validate")} onClick={onValidate}><RefreshCw className={validating ? "spin" : undefined} />{validating ? "Validating Azure…" : validation ? "Validate again" : "Validate connection"}</ConnectionActionButton>}</div></div>
      <div className={collecting ? "current" : collectionStatus.complete ? "complete" : collectionStatus.hasResults ? "attention" : "pending"}><span>{collectionStatus.complete ? <Check /> : "4"}</span><div><strong>4. Collect declared Azure evidence</strong><small>Read the selected Azure control-plane evidence and opt-in Foundry runtime metadata without storing app-setting values, prompts, responses, or caller identities. Each selected collection plane has its own result.</small>{connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton className="primary-action" disabled={collecting || validating || !connectionActionAvailable(connection, "collect")} onClick={onCollect}><CloudCog className={collecting ? "spin" : undefined} />{collecting ? "Collecting Azure evidence…" : collectionStatus.hasResults ? "Collect evidence again" : "Collect Azure evidence"}</ConnectionActionButton>}{collection && <small className="validation-progress-note">Deployment evidence: {collection.subscription_count - collection.failed_count - collection.partial_count} complete · {collection.partial_count} partial · {collection.failed_count} failed · finished {formatTime(collection.completed_at)}</small>}{runtimeCollection && connection.declared_scopes.includes("azure.agent_runtime_activity") && <small className="validation-progress-note">Foundry runtime: {runtimeCollection.state} · {runtimeCollection.activities ?? 0} activity events · finished {formatTime(runtimeCollection.completed_at)}</small>}</div></div>
    </div>
    <div className="connection-section"><h4>Validation coverage</h4>{validation ? <><div className={`validation-summary ${validation.health_state}`}><strong>{validation.summary}</strong><small>Checked {formatTime(validation.completed_at)} · observed subscriptions {validation.account_id_observed ?? "not established"}</small></div><div className="validation-grid">{validation.results.map((result) => <div key={`${result.subscription_id}:${result.plane}`} className={result.state}><span>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{result.label}</strong><small>{result.subscription_name ?? result.subscription_id} · all resource locations</small><p>{result.detail}</p></div></div>)}</div></> : <div className="connection-unknown"><CircleHelp /><span><strong>Not validated</strong><small>Run the Cloud Shell setup, select subscriptions, and paste its completion code first.</small></span></div>}</div>
    <details className="connection-permissions"><summary>Review {permissions.length || 2} declared Azure permissions</summary><div>{(permissions.length ? permissions : ["Microsoft.Resources/subscriptions/read", "Microsoft.Authorization/roleAssignments/read"]).map((permission) => <code key={permission}>{permission}</code>)}</div><p>The customer grants Azure Reader only at selected subscription scopes. This does not grant Microsoft Graph/Entra directory reads, data-plane access, secret access, prompt access, response access, or remediation.</p></details>
    <div className="connection-safeguards"><div><strong>Connection lifecycle</strong><span>Disabling prevents further validation. Deleting removes only connection configuration and validation history; Azure role assignments must be removed in Azure and collected evidence remains.</span>{credential?.service_principal_id && <code>Service principal {credential.service_principal_id}</code>}</div>{connection.lifecycle_state === "active" ? <ConnectionActionButton disabled={busy === `disable:${connection.id}`} onClick={onDisable}><Power /> Disable</ConnectionActionButton> : <ConnectionActionButton className="danger-action" disabled={busy === `delete:${connection.id}`} onClick={onDelete}><Trash2 /> Delete configuration</ConnectionActionButton>}</div>
  </section>;
}

function GcpConnectionDetail({ connection, busy, launch, completionCode, onCompletionCode, onPrepare, onComplete, onCollect, onValidate, onDisable, onDelete }: { connection: Connection; busy: string | null; launch?: GcpSetupLaunch; completionCode: string; onCompletionCode: (value: string) => void; onPrepare: () => void; onComplete: () => void; onCollect: () => void; onValidate: () => void; onDisable: () => void; onDelete: () => void }) {
  const canWrite = useContext(ConnectionActionContext);
  const validation = connection.last_validation;
  const projects = connection.configuration.projects ?? [];
  const setupComplete = projects.length > 0;
  const preparing = busy === `launch:${connection.id}`;
  const completing = busy === `complete:${connection.id}`;
  const validating = connection.validation_state === "running" || busy === `validate:${connection.id}` || completing;
  const collecting = connection.deployment_collection_state === "running" || busy === `collect-gcp:${connection.id}`;
  const collection = connection.last_deployment_collection && "project_count" in connection.last_deployment_collection ? connection.last_deployment_collection : null;
  const credential = connection.credential_reference.type === "gcp_service_account" ? connection.credential_reference : null;
  const permissions = [...new Set(connection.coverage_plan.flatMap((item) => item.permissions))].sort();
  return <section className="panel connection-detail">
    <div className="connection-detail-head"><div><span>GOOGLE CLOUD</span><h3>{connection.display_name}</h3><code>{credential?.principal_email}</code></div><ConnectionHealth connection={connection} /></div>
    <div className="setup-progress">
      <div className="complete"><span><Check /></span><div><strong>1. Connection plan created</strong><small>A unique keyless Denali service account, declared scopes, and customer-controlled project-selection boundary are recorded. No customer key or user token is requested.</small></div></div>
      <div className={setupComplete ? "complete" : "current"}>
        <span>{setupComplete ? <Check /> : "2"}</span>
        <div>
          <strong>2. Select projects and grant bounded read access</strong>
          <small>Google Cloud Shell enumerates active projects visible to your signed-in identity. Cloud Asset Viewer and Logs Viewer are granted only to projects you select; every resource location inside them remains in scope.</small>
          {!launch && <ConnectionActionButton className="primary-action" aria-busy={preparing} disabled={preparing || !connection.setup_capabilities.gcp_cloud_shell} onClick={onPrepare}>{preparing ? <RefreshCw className="spin" /> : <ExternalLink />}{preparing ? "Preparing Google Cloud setup…" : setupComplete ? "Prepare Google Cloud setup again" : "Prepare Google Cloud setup"}</ConnectionActionButton>}
          {launch && <div className="connection-setup-actions">
            <div className="connection-launch-actions"><ConnectionSetupLink className="primary-action" href={launch.cloud_shell_url} target="_blank" rel="noreferrer"><ExternalLink />1. Open Cloud Shell</ConnectionSetupLink><ConnectionSetupLink className="secondary-action" href={launch.script_url} download><Download />Download script</ConnectionSetupLink></div>
            <small className="connection-setup-guidance">Cloud Shell uses your existing Google session only to enumerate projects and update IAM policies. Denali never receives that session or a customer service-account key.</small>
            <div className="connection-setup-card">
              <div className="connection-setup-card-head"><span>Step 2</span><div><strong>Run the setup command in Cloud Shell</strong><small>Copy the complete command below, then paste and run it in the Cloud Shell tab.</small></div></div>
              <CopyableSetupValue value={launch.setup_command} ariaLabel="Google Cloud Shell setup command" copyLabel="Copy command" copiedMessage="Command copied to your clipboard." disabled={completing} />
              <small className="connection-setup-note">The command downloads the same reviewable script shown by Download script. Its URL expires at {formatTime(launch.expires_at)}.</small>
            </div>
            <div className="connection-setup-card">
              <div className="connection-setup-card-head"><span>Step 3</span><div><strong>Paste the completion code</strong><small>Cloud Shell prints this code after you select projects and approve their read-only access.</small></div></div>
              <textarea className="connection-completion-code" aria-label="Google Cloud setup completion code" disabled={!canWrite || completing} value={completionCode} onChange={(event) => onCompletionCode(event.target.value)} placeholder="DENALI_GCP_SETUP_COMPLETE=…" spellCheck={false} />
              <div className="connection-completion-actions"><small>New Google Cloud IAM bindings can take several minutes to propagate. Denali retries before recording a partial result.</small><ConnectionActionButton className={`primary-action ${completing ? "is-loading" : ""}`} type="button" aria-busy={completing} disabled={completing || !completionCode.trim()} onClick={onComplete}>{completing && <RefreshCw className="spin" />}{completing ? "Waiting for IAM propagation…" : "Complete setup and validate"}</ConnectionActionButton></div>
            </div>
          </div>}
          {!connection.setup_capabilities.gcp_cloud_shell && <small className="launch-unavailable">Cloud Shell setup requires Denali’s Google Cloud service account and private onboarding-script publisher.</small>}
          {setupComplete && <div className="azure-subscriptions"><strong>{projects.length} selected project{projects.length === 1 ? "" : "s"}</strong>{projects.map((project) => <code key={project.id}>{project.name} · {project.id} · {project.number}</code>)}</div>}
        </div>
      </div>
      <div className={validation ? (connection.health_state === "healthy" ? "complete" : "attention") : "pending"}><span>{connection.health_state === "healthy" ? <Check /> : "3"}</span><div><strong>3. Validate every selected project</strong><small>Denali binds each exact project ID and immutable project number first, then validates every declared project-wide plane independently.</small>{connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton className="primary-action" disabled={validating || !connectionActionAvailable(connection, "validate")} onClick={onValidate}><RefreshCw className={validating ? "spin" : undefined} />{validating ? "Validating Google Cloud…" : validation ? "Validate again" : "Validate connection"}</ConnectionActionButton>}</div></div>
      <div className={collection ? (collection.state === "complete" ? "complete" : "attention") : "pending"}><span>{collection?.state === "complete" ? <Check /> : "4"}</span><div><strong>4. Collect declared Google Cloud evidence</strong><small>Read selected Vertex AI, Agent Builder, Dialogflow, audit activity, and deployment planes through bounded Google Cloud APIs without storing environment values, prompts, or responses.</small>{connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton className="primary-action" disabled={collecting || validating || !connectionActionAvailable(connection, "collect")} onClick={onCollect}><CloudCog className={collecting ? "spin" : undefined} />{collecting ? "Collecting Google Cloud evidence…" : collection ? "Collect evidence again" : "Collect Google Cloud evidence"}</ConnectionActionButton>}{collection && <small className="validation-progress-note">{collection.project_count - collection.failed_count - collection.partial_count} complete · {collection.partial_count} partial · {collection.failed_count} failed · finished {formatTime(collection.completed_at)}</small>}</div></div>
    </div>
    <div className="connection-section"><h4>Validation coverage</h4>{validation ? <><div className={`validation-summary ${validation.health_state}`}><strong>{validation.summary}</strong><small>Checked {formatTime(validation.completed_at)} · observed projects {validation.account_id_observed ?? "not established"}</small></div><div className="validation-grid">{validation.results.map((result) => <div key={`${result.project_id}:${result.plane}`} className={result.state}><span>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{result.label}</strong><small>{result.project_name ?? result.project_id} · all resource locations</small><p>{result.detail}</p></div></div>)}</div></> : <div className="connection-unknown"><CircleHelp /><span><strong>Not validated</strong><small>Select projects in Cloud Shell and paste its completion code first.</small></span></div>}</div>
    <details className="connection-permissions"><summary>Review {permissions.length || 2} declared Google Cloud permissions</summary><div>{(permissions.length ? permissions : ["cloudasset.assets.searchAllResources", "logging.logEntries.list"]).map((permission) => <code key={permission}>{permission}</code>)}</div><p>The customer grants Cloud Asset Viewer and Logs Viewer only on selected projects. This does not grant writes, service-account key access, prompt or response contents, or remediation.</p></details>
    <div className="connection-safeguards"><div><strong>Connection lifecycle</strong><span>Disabling prevents further validation. Deleting removes only connection configuration and validation history; customer-project IAM bindings and the Denali-owned service account require separate cleanup, while collected evidence remains.</span>{credential?.principal_unique_id && <code>Immutable service-account ID {credential.principal_unique_id}</code>}</div>{connection.lifecycle_state === "active" ? <ConnectionActionButton disabled={busy === `disable:${connection.id}`} onClick={onDisable}><Power /> Disable</ConnectionActionButton> : <ConnectionActionButton className="danger-action" disabled={busy === `delete:${connection.id}`} onClick={onDelete}><Trash2 /> Delete configuration</ConnectionActionButton>}</div>
  </section>;
}

function AzureReposConnectionDetail({ connection, busy, onPrepare, onComplete, onCollect, onValidate, onDisable, onDelete }: { connection: Connection; busy: string | null; onPrepare: () => void; onComplete: (repositoryIds: string[]) => void; onCollect: () => void; onValidate: () => void; onDisable: () => void; onDelete: () => void }) {
  const canWrite = useContext(ConnectionActionContext);
  const candidates = connection.configuration.repository_candidates ?? [];
  const repositories = connection.configuration.repositories ?? [];
  const candidateKey = candidates.map((item) => String(item.id)).join(",");
  const [selectedIds, setSelectedIds] = useState<string[]>(() => candidates.map((item) => String(item.id)));
  useEffect(() => setSelectedIds(candidateKey ? candidateKey.split(",") : []), [connection.id, candidateKey]);
  const setupComplete = repositories.length > 0;
  const selectionPending = connection.configuration.onboarding?.status === "selection_pending" && candidates.length > 0;
  const completing = busy === `complete:${connection.id}`;
  const validating = connection.validation_state === "running" || busy === `validate:${connection.id}`;
  return <section className="panel connection-detail">
    <div className="connection-detail-head"><div><span>AZURE REPOS</span><h3>{connection.display_name}</h3><code>dev.azure.com/{connection.configuration.organization}</code></div><ConnectionHealth connection={connection} /></div>
    <div className="setup-progress">
      <div className="complete"><span><Check /></span><div><strong>1. Connection plan created</strong><small>The Microsoft Entra tenant, Azure DevOps organization, and read-only vso.code boundary are recorded.</small></div></div>
      <div className={selectionPending || setupComplete ? "complete" : "current"}><span>{selectionPending || setupComplete ? <Check /> : "2"}</span><div><strong>2. Prove Azure DevOps access</strong><small>Sign in with a user who can see this organization. Denali lists repository metadata, then immediately discards the delegated token.</small><ConnectionActionButton className="primary-action" aria-busy={busy === `launch:${connection.id}`} disabled={busy === `launch:${connection.id}` || !connection.setup_capabilities.azure_repos_oauth} onClick={onPrepare}>{busy === `launch:${connection.id}` ? <RefreshCw className="spin" /> : <ExternalLink />}{busy === `launch:${connection.id}` ? "Opening Microsoft…" : "Authorize with Microsoft"}</ConnectionActionButton></div></div>
      <div className={setupComplete ? "complete" : selectionPending ? "current" : "pending"}><span>{setupComplete ? <Check /> : "3"}</span><div><strong>3. Select exact repositories</strong><small>Add Denali’s enterprise application as a Basic Azure DevOps user, grant read access only to the intended projects or repositories, then choose the exact retained boundary.</small>{selectionPending && <fieldset className="azure-subscriptions connection-selection-fieldset" disabled={!canWrite || completing}><legend className="sr-only">Select exact Azure Repos repositories</legend><strong>{candidates.length} authorized repositories</strong>{candidates.map((repository) => <label key={String(repository.id)}><input type="checkbox" checked={selectedIds.includes(String(repository.id))} onChange={() => setSelectedIds((current) => current.includes(String(repository.id)) ? current.filter((id) => id !== String(repository.id)) : [...current, String(repository.id)])} /><span>{repository.full_name}</span></label>)}<ConnectionActionButton className="primary-action" type="button" aria-busy={completing} disabled={selectedIds.length === 0 || completing} onClick={() => onComplete(selectedIds)}>{completing && <RefreshCw className="spin" />}{completing ? "Verifying app access…" : "Save and verify selection"}</ConnectionActionButton>{completing && <small className="connection-field-lock-note">Repository selection is locked while Denali verifies the app identity.</small>}</fieldset>}{setupComplete && <div className="azure-subscriptions"><strong>{repositories.length} exact repositor{repositories.length === 1 ? "y" : "ies"}</strong>{repositories.map((repository) => <code key={String(repository.id)}>{repository.full_name} · {repository.id}</code>)}</div>}</div></div>
      <div className={connection.last_validation ? (connection.health_state === "healthy" ? "complete" : "attention") : "pending"}><span>{connection.health_state === "healthy" ? <Check /> : "4"}</span><div><strong>4. Validate app-only read access</strong><small>Denali rebinds repository and project UUIDs, then validates metadata and the default revision independently.</small>{setupComplete && <ConnectionActionButton className="primary-action" disabled={validating || !connectionActionAvailable(connection, "validate")} onClick={onValidate}><RefreshCw className={validating ? "spin" : undefined} />{validating ? "Validating…" : "Validate again"}</ConnectionActionButton>}</div></div>
      <div className={connection.last_source_collection ? (connection.last_source_collection.state === "complete" ? "complete" : "attention") : "pending"}><span>{connection.last_source_collection?.state === "complete" ? <Check /> : "5"}</span><div><strong>5. Collect source and correlate</strong><small>Each default branch is resolved to an immutable commit. Bounded files are analyzed transiently for inventory, posture, and exact code-to-cloud evidence.</small>{setupComplete && <ConnectionActionButton className="primary-action" disabled={connection.source_collection_state === "running" || validating} onClick={onCollect}><GitBranch />{connection.source_collection_state === "running" ? "Collecting…" : "Collect source & correlate"}</ConnectionActionButton>}</div></div>
    </div>
    <div className="connection-section"><h4>Validation coverage</h4>{connection.last_validation ? <><div className={`validation-summary ${connection.last_validation.health_state}`}><strong>{connection.last_validation.summary}</strong><small>Checked {formatTime(connection.last_validation.completed_at)} · observed organization {connection.last_validation.account_id_observed ?? "not established"}</small></div><div className="validation-grid">{connection.last_validation.results.map((result) => <div key={`${result.repository_id}:${result.plane}`} className={result.state}><span>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{result.label}</strong><small>{result.repository_full_name}</small><p>{result.detail}</p></div></div>)}</div></> : <div className="connection-unknown"><CircleHelp /><span><strong>Not validated</strong><small>Authorize, select repositories, and verify Denali’s app access first.</small></span></div>}</div>
    <ConnectionCollectionResults connection={connection} />
    <details className="connection-permissions"><summary>Review Azure Repos permission boundary</summary><div><code>vso.code</code></div><p>Read source code, branches, commits, and repository metadata only. This connection cannot push code, create pull requests, administer projects, read pipeline secrets, or retain Microsoft user tokens.</p></details>
    <div className="connection-safeguards"><div><strong>Connection lifecycle</strong><span>Disabling stops validation and collection. Deleting removes Denali’s configuration; remove the enterprise application from Azure DevOps separately. Previously collected evidence remains.</span>{connection.credential_reference.type === "azure_repos_service_principal" && <code>Application ID {connection.credential_reference.client_id}</code>}</div>{connection.lifecycle_state === "active" ? <ConnectionActionButton disabled={busy === `disable:${connection.id}`} onClick={onDisable}><Power /> Disable</ConnectionActionButton> : <ConnectionActionButton className="danger-action" disabled={busy === `delete:${connection.id}`} onClick={onDelete}><Trash2 /> Delete configuration</ConnectionActionButton>}</div>
  </section>;
}

function GitHubConnectionDetail({ connection, busy, navigation, onPrepare, onCollect, onValidate, onDisable, onDelete }: { connection: Connection; busy: string | null; navigation: FilterNavigation; onPrepare: () => void; onCollect: (retryOf?: string) => void; onValidate: () => void; onDisable: () => void; onDelete: () => void }) {
  const canWrite = useContext(ConnectionActionContext);
  const validation = connection.last_validation;
  const presentation = githubConnectionPresentation(connection.credential_reference.type);
  const repositories = connection.configuration.repositories ?? [];
  const setupComplete = repositories.length > 0;
  const preparing = busy === `launch:${connection.id}`;
  const validating = connection.validation_state === "running" || busy === `validate:${connection.id}`;
  const credential = ["github_app_installation", "platform_shared_github"].includes(connection.credential_reference.type) ? connection.credential_reference as { installation_id?: number; app_slug?: string } : null;
  const permissions = [...new Set(connection.coverage_plan.flatMap((item) => item.permissions))].sort();
  const validationFilter = (["attention", "all", "passed"] as const).includes(navigation.values.validation as "attention" | "all" | "passed")
    ? navigation.values.validation as "attention" | "all" | "passed"
    : "attention";
  const recordedResults = validation?.results ?? [];
  const recordedByRepository = recordedResults.reduce((grouped, result) => {
    if (result.repository_id === undefined) return grouped;
    grouped.set(result.repository_id, [...(grouped.get(result.repository_id) ?? []), result]);
    return grouped;
  }, new Map<number | string, ConnectionValidationResult[]>());
  const repositoryIds = new Set(repositories.map((repository) => repository.id));
  const repositoryGroups = repositories.map((repository) => {
    const recorded = recordedByRepository.get(repository.id) ?? [];
    const declared = connection.coverage_plan.filter((item) => item.repository_id === repository.id);
    const missing = declared
      .filter((item) => !recorded.some((result) => result.plane === item.plane))
      .map<ConnectionValidationResult>((item) => ({
        scope: item.scope,
        plane: item.plane,
        label: item.label,
        region: item.region,
        state: "unknown",
        detail: "No validation result was recorded for this declared plane.",
        repository_id: repository.id,
        repository_full_name: repository.full_name,
      }));
    const results = [...recorded, ...missing].sort((left, right) => validationStateRank(left.state) - validationStateRank(right.state) || left.label.localeCompare(right.label));
    const attention = results.filter((result) => result.state === "failed" || result.state === "unknown").length;
    const passed = results.filter((result) => result.state === "passed").length;
    return { repository, results, attention, passed };
  }).sort((left, right) => Number(right.attention > 0) - Number(left.attention > 0) || left.repository.full_name.localeCompare(right.repository.full_name));
  const unboundResults = recordedResults.filter((result) => result.repository_id === undefined || !repositoryIds.has(result.repository_id));
  const attentionRepositories = repositoryGroups.filter((group) => group.attention > 0).length;
  const passingRepositories = repositoryGroups.filter((group) => group.results.length > 0 && group.attention === 0).length;
  const totalPassed = repositoryGroups.reduce((total, group) => total + group.passed, 0);
  const totalAttention = repositoryGroups.reduce((total, group) => total + group.attention, 0) + unboundResults.length;
  const effectiveFilter = validationFilter === "attention" && attentionRepositories === 0 && unboundResults.length === 0 ? "all" : validationFilter;
  const visibleGroups = repositoryGroups.filter((group) => effectiveFilter === "all" || (effectiveFilter === "attention" ? group.attention > 0 : group.attention === 0));
  const collecting = connection.source_collection_state === "running" || busy === `collect:${connection.id}`;
  const collection = connection.last_source_collection;
  const retryHintId = useId();
  const collectionCounts = collection ? githubSourceCollectionCounts(collection) : null;
  const retryAvailable = Boolean(collection?.job_id && (collection.partial_count > 0 || collection.failed_count > 0 || (collection.completed_repository_count ?? collection.repository_count) < collection.repository_count) && canWrite && connection.lifecycle_state === "active");
  const incompleteCount = collectionCounts ? collectionCounts.partial + collectionCounts.failed + collectionCounts.remaining : 0;
  const sourceProgress = githubSourceCollectionProgress(connection);
  const collectionComplete = connectionCollectionStatus(connection).complete;
  return <section className="panel connection-detail">
    <div className="connection-detail-head"><div><span>GITHUB</span><h3>{connection.display_name}</h3><code>{connection.configuration.account_login ? `${connection.configuration.account_type ?? "Account"} ${connection.configuration.account_login}` : credential ? `GitHub App ${credential.app_slug}` : "GitHub App"}</code></div><ConnectionHealth connection={connection} /></div>
    <div className="setup-progress">
      <div className="complete"><span><Check /></span><div><strong>{presentation.planTitle}</strong><small>{presentation.planDetail}</small></div></div>
      <GitHubSetupStep credentialType={connection.credential_reference.type} setupComplete={setupComplete} preparing={preparing} canLaunch={canWrite && connection.setup_capabilities.github_app} onPrepare={onPrepare}>{setupComplete && <div className="azure-subscriptions github-saved-repositories" role="region" aria-label="Saved GitHub repositories" tabIndex={0}><strong>{repositories.length} exact repositor{repositories.length === 1 ? "y" : "ies"}</strong>{repositories.map((repository) => <code key={repository.id}>{repository.full_name} · ID {repository.id}{repository.private ? " · private" : " · public"}</code>)}{connection.configuration.installation_repository_selection === "all" && <small>{presentation.allRepositoriesDetail}</small>}</div>}</GitHubSetupStep>
      <div className={validation ? (connection.health_state === "healthy" ? "complete" : "attention") : "pending"}><span>{connection.health_state === "healthy" ? <Check /> : "3"}</span><div><strong>3. Validate every exact repository</strong><small>{presentation.validationDetail}</small>{connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton className="primary-action" disabled={validating || !connectionActionAvailable(connection, "validate")} onClick={onValidate}><RefreshCw className={validating ? "spin" : undefined} />{validating ? "Validating GitHub…" : validation ? "Validate again" : "Validate connection"}</ConnectionActionButton>}{validating && <small className="validation-progress-note">Validation continues in the background. This page refreshes automatically when every repository is complete.</small>}</div></div>
      <div className={collecting ? "current" : collection ? (collectionComplete ? "complete" : "attention") : "pending"}><span>{!collecting && collectionComplete ? <Check /> : "4"}</span><div className="github-collection-content"><strong>4. Collect source and correlate</strong><small>Denali resolves each default branch to an immutable commit, downloads only bounded analysis inputs with a repository-scoped token, and joins literal deployment identifiers to independently observed cloud workloads.</small>
        {(retryAvailable || (connection.lifecycle_state === "active" && setupComplete)) && <div className="github-collection-actions" role="group" aria-label="GitHub source collection actions" aria-busy={collecting}>
          {retryAvailable && <ConnectionActionButton type="button" className="primary-action" aria-describedby={retryHintId} disabled={collecting || validating || !connectionActionAvailable(connection, "collect")} onClick={() => onCollect(collection!.job_id)}><RefreshCw aria-hidden="true" />Retry incomplete repositories only</ConnectionActionButton>}
          {connection.lifecycle_state === "active" && setupComplete && <ConnectionActionButton type="button" className={retryAvailable ? "secondary-action" : "primary-action"} aria-busy={collecting} disabled={collecting || validating || !connectionActionAvailable(connection, "collect")} onClick={() => onCollect()}>{collecting ? <RefreshCw className="spin" aria-hidden="true" /> : <GitBranch aria-hidden="true" />}{collecting ? sourceProgress?.waiting ? "Waiting for GitHub quota…" : "Collecting and correlating…" : collection ? "Collect and correlate again" : "Collect source & correlate"}</ConnectionActionButton>}
        </div>}
        {retryAvailable && <small className="github-collection-hint" id={retryHintId}>Retry targets {incompleteCount} incomplete {incompleteCount === 1 ? "repository" : "repositories"}; completed results keep their original timestamps. Collect and correlate again re-reads all saved repositories. File and parser limits may still leave partial coverage.</small>}
        {collecting && <div className="validation-progress-note github-collection-progress" aria-label="GitHub source collection progress" role="status" aria-live="polite" aria-atomic="true"><strong>{sourceProgress?.summary ?? "Starting resumable source collection"}</strong><p>{sourceProgress?.detail ?? "Denali is preparing the first batch. Collection continues in the background; no new collection is needed."}</p>{sourceProgress && <p>{sourceProgress.complete} complete · {sourceProgress.partial} partial · {sourceProgress.failed} failed so far. Access health is separate from source coverage.</p>}{connection.source_collection_progress?.job_id && <small>Collection run <code>{connection.source_collection_progress.job_id}</code></small>}{sourceProgress?.updatedAt && <small>Progress updated <time dateTime={sourceProgress.updatedAt}>{formatTime(sourceProgress.updatedAt)}</time></small>}</div>}
        {collection && (collecting ? <details className="github-collection-history" aria-label="Previous GitHub collection result"><summary>Previous run: {titleCase(collection.state)} · finished <time dateTime={collection.completed_at}>{formatTime(collection.completed_at)}</time></summary><GitHubCollectionResult collection={collection} /></details> : <div className="github-collection-result" data-state={collection.state} aria-label="GitHub collection result"><p className="github-collection-result-heading">Latest result: <span>{titleCase(collection.state)}</span> · finished <time dateTime={collection.completed_at}>{formatTime(collection.completed_at)}</time></p><GitHubCollectionResult collection={collection} /></div>)}
      </div></div>
    </div>
    <div className="connection-section"><h4>Validation coverage</h4>{validation ? <><div className={`validation-summary ${validation.health_state}`}><strong>{validation.summary}</strong><small>Checked {formatTime(validation.completed_at)} · observed GitHub account ID {validation.account_id_observed ?? "not established"}</small></div><div className="github-validation-overview"><div><small>Exact repositories</small><strong>{repositories.length}</strong><span>{attentionRepositories > 0 ? `${attentionRepositories} need attention` : unboundResults.length > 0 ? `${unboundResults.length} unbound result${unboundResults.length === 1 ? "" : "s"}` : "All repository boundaries checked"}</span></div><div><small>Independent plane checks</small><strong>{repositoryGroups.reduce((total, group) => total + group.results.length, 0)}</strong><span>Metadata · Contents · Actions</span></div><div className="passed"><small>Passed</small><strong>{totalPassed}</strong><span>Successful read checks</span></div><div className={totalAttention > 0 ? "attention" : "passed"}><small>Failed or unknown</small><strong>{totalAttention}</strong><span>{totalAttention > 0 ? "Expanded below" : "No unresolved checks"}</span></div></div><div className="github-validation-toolbar"><div><strong>Repository results</strong><small>Failures and unknowns are listed first. Passing repositories stay compact until expanded.</small></div><div role="group" aria-label="Filter repository validation results"><button type="button" className={effectiveFilter === "attention" ? "active" : ""} disabled={attentionRepositories === 0 && unboundResults.length === 0} onClick={() => navigation.set("validation", "attention", "attention")}>Needs attention <span>{attentionRepositories + (unboundResults.length > 0 ? 1 : 0)}</span></button><button type="button" className={effectiveFilter === "all" ? "active" : ""} onClick={() => navigation.set("validation", "all", "attention")}>All <span>{repositoryGroups.length + (unboundResults.length > 0 ? 1 : 0)}</span></button><button type="button" className={effectiveFilter === "passed" ? "active" : ""} disabled={passingRepositories === 0} onClick={() => navigation.set("validation", "passed", "attention")}>Passing <span>{passingRepositories}</span></button></div></div>{effectiveFilter !== "passed" && unboundResults.length > 0 && <details className="github-repository-validation attention" open><summary><span className="github-repository-state"><CircleAlert /></span><span><strong>Unbound validation results</strong><small>These results do not match a repository in the recorded exact boundary.</small></span><span className="github-plane-statuses" /><span className="github-repository-counts"><b>{unboundResults.length} unknown</b></span></summary><div className="github-plane-results">{unboundResults.map((result, index) => <GitHubValidationResult key={`${result.repository_id ?? "unbound"}:${result.plane}:${index}`} result={result} />)}</div></details>}<div className="github-repository-validations">{visibleGroups.map((group) => <details className={`github-repository-validation ${group.attention > 0 ? "attention" : "passed"}`} key={group.repository.id} open={group.attention > 0}><summary><span className="github-repository-state">{group.attention > 0 ? <CircleAlert /> : <CircleCheck />}</span><span><strong>{group.repository.full_name}</strong><small><code>Repository ID {group.repository.id}</code><code>Node ID {group.repository.node_id}</code></small></span><span className="github-plane-statuses">{group.results.map((result) => <i className={result.state} key={result.plane} title={`${result.label}: ${titleCase(result.state)}`}>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}<em>{result.label.replace("Repository ", "")}</em></i>)}</span><span className="github-repository-counts"><b className={group.attention > 0 ? "attention" : "passed"}>{group.attention > 0 ? `${group.attention} need attention` : `${group.passed} passed`}</b><small>{group.attention > 0 ? "Details expanded" : "Details collapsed"}</small></span></summary><div className="github-plane-results">{group.results.map((result) => <GitHubValidationResult key={`${group.repository.id}:${result.plane}`} result={result} />)}</div></details>)}</div>{visibleGroups.length === 0 && <div className="connection-unknown"><CircleHelp /><span><strong>No repositories match this filter</strong><small>Choose another result filter to inspect the recorded repository boundary.</small></span></div>}</> : <div className="connection-unknown"><CircleHelp /><span><strong>Not validated</strong><small>{presentation.notValidatedDetail}</small></span></div>}</div>
    <details className="connection-permissions"><summary>Review {permissions.length || 3} declared GitHub permissions</summary><div>{(permissions.length ? permissions : ["metadata:read", "contents:read", "actions:read"]).map((permission) => <code key={permission}>{permission}</code>)}</div><p>This slice cannot write source, dispatch workflows, read Actions secrets, administer repositories, receive webhooks, or access repositories outside the recorded immutable IDs. Branch-protection posture is not claimed.</p></details>
    <div className="connection-safeguards"><div><strong>Connection lifecycle</strong><span>{presentation.lifecycleDetail}</span>{credential?.installation_id && <code>Installation ID {credential.installation_id}</code>}{connection.configuration.installer && <code>Verified installer {connection.configuration.installer.login} · user ID {connection.configuration.installer.id}</code>}</div>{connection.lifecycle_state === "active" ? <ConnectionActionButton disabled={busy === `disable:${connection.id}`} onClick={onDisable}><Power />{presentation.shared ? "Disconnect from Denali" : "Disable"}</ConnectionActionButton> : <ConnectionActionButton className="danger-action" disabled={busy === `delete:${connection.id}`} onClick={onDelete}><Trash2 /> Delete configuration</ConnectionActionButton>}</div>
  </section>;
}

function GitHubCollectionResult({ collection }: { collection: NonNullable<Connection["last_source_collection"]> }) {
  const counts = githubSourceCollectionCounts(collection);
  const retained = Math.min(counts.processed, Math.max(0, collection.retained_repository_count ?? 0));
  const retryContext = <>{collection.job_id && <small>Collection run <code>{collection.job_id}</code></small>}{retained > 0 && <p>{retained} earlier complete results retained without new provider reads · {counts.processed - retained} repositories refreshed in this retry. Retained evidence keeps its original collection time.</p>}</>;
  return <><p className="github-collection-counts">{counts.complete} complete · {counts.partial} partial · {counts.failed} failed · {counts.total} repositories</p>{retryContext}{counts.remaining > 0 && <p>{counts.processed} of {counts.total} repositories processed · {counts.remaining} unprocessed. This run ended before the saved selection was fully processed.</p>}{collection.detail && <p>{collectionDiagnostic(collection.detail)}</p>}<small>A finished run does not imply complete coverage when any repository is partial, failed, or unprocessed. Access validation is independent.</small></>;
}

function validationStateRank(state: ConnectionValidationResult["state"]) {
  return state === "failed" ? 0 : state === "unknown" ? 1 : state === "not_applicable" ? 2 : 3;
}

function GitHubValidationResult({ result }: { result: ConnectionValidationResult }) {
  return <div className={result.state}><span>{result.state === "passed" ? <CircleCheck /> : result.state === "failed" ? <CircleAlert /> : <CircleHelp />}</span><div><strong>{result.label}</strong><small>{titleCase(result.state)} · {titleCase(result.plane)}</small><p>{result.detail}</p></div></div>;
}

function Sources({ coverage }: { coverage: Coverage[] }) {
  const grouped = coverage.reduce<Map<string, Coverage[]>>((result, item) => {
    const key = `${item.connector_id}:${item.connection_id}`;
    result.set(key, [...(result.get(key) ?? []), item]);
    return result;
  }, new Map());
  return <div className="page-stack"><section className="page-intro"><div><span className="eyebrow">COVERAGE BEFORE COUNTS</span><h2>Know exactly what each source could see.</h2><p>Denali keeps partial, failed, unsupported, and unknown coverage visible—never disguised as zero risk.</p></div></section><section className="source-grid">{[...grouped.entries()].map(([key, items]) => {
    const healthy = items.every((item) => item.state === "complete");
    const scopes = [...new Set(items.map((item) => item.scope))];
    const latestCollection = items.reduce((latest, item) => item.collected_at > latest ? item.collected_at : latest, items[0].collected_at);
    const fixtureSource = items[0].connector_id === "denali.demo" || items[0].connector_id.startsWith("denali.demo.");
    const HealthIcon = healthy ? CircleCheck : CircleAlert;
    return <div className="panel source-card" key={key}>
      <div className="source-card-head"><span className="connector-icon"><Waypoints /></span><div><span>CONNECTOR</span><h3>{items[0].connector_id}</h3><p>{items[0].connection_id}</p></div><span className={`source-health ${healthy ? "healthy" : "attention"}`}><HealthIcon /> {healthy ? "Healthy" : "Needs attention"}</span></div>
      <div className="source-meta"><span><Clock3 />Last collection <strong>{formatTime(latestCollection)}</strong></span><span><Fingerprint />{scopes.length === 1 ? "Scope" : "Scopes"} <strong>{scopes.length === 1 ? scopes[0] : `${scopes.length} declared scopes`}</strong></span></div>
      <div className="source-planes"><h4>Declared collection planes</h4>{items.map((item) => <CoverageRow key={`${item.plane}-${item.scope}`} item={item} />)}</div>
      {fixtureSource && <div className="fixture-banner"><CircleHelp /><span><strong>Transparent fixture source</strong>This connector exists only to exercise the local product experience.</span></div>}
    </div>;
  })}</section></div>;
}

function ResourceDrawer({
  assetId,
  tab,
  onTab,
  onClose,
  onOpenAsset,
  onOpenActivity,
  onUpdated,
  canWrite,
}: {
  assetId: string;
  tab: DetailTab;
  onTab: (tab: string) => void;
  onClose: () => void;
  onOpenAsset: (id: string) => void;
  onOpenActivity: (id: string) => void;
  onUpdated: () => void;
  canWrite: boolean;
}) {
  const [detail, setDetail] = useState<AssetDetail | null>(null);
  const [assetActivities, setAssetActivities] = useState<RuntimeActivity[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setDetail(null); setAssetActivities([]); setError(null);
    Promise.all([api.asset(assetId), api.activityForAsset(assetId)])
      .then(([asset, activity]) => {
        setDetail(asset);
        setAssetActivities(activity.items);
      })
      .catch((cause) => setError(cause instanceof Error ? cause.message : "Unable to load resource"));
  }, [assetId]);

  async function updateGovernance(status: Asset["governance_status"]) {
    if (!detail || saving) return;
    setSaving(true);
    try {
      await api.governance(detail.id, { status, owner: detail.owner, notes: detail.notes });
      setDetail({ ...detail, governance_status: status });
      void onUpdated();
    } finally { setSaving(false); }
  }

  const itemMeta = detail ? meta(detail.kind) : FALLBACK_META;
  const Icon = itemMeta.icon;
  return <div className="drawer-layer"><button className="drawer-scrim" onClick={onClose} aria-label="Close resource detail" /><aside className="resource-drawer" aria-label="Resource detail">
    {!detail && !error ? <LoadingState compact /> : error ? <ErrorState message={error} /> : detail && <>
      <div className="drawer-header"><button className="drawer-close" onClick={onClose}><X /></button><span className={`asset-icon large ${itemMeta.color}`}><Icon /></span><div><span>{itemMeta.label}</span><h2>{detail.assertions[0]?.display_name ?? shortKey(detail.natural_key)}</h2><p>{detail.natural_key}</p></div><span className={`lifecycle-badge ${detail.lifecycle_state}`}><span />{titleCase(detail.lifecycle_state)}</span></div>
      {canWrite ? <div className="drawer-actions"><span>Governance</span>{(["approved", "unreviewed", "unwanted"] as const).map((status) => <button key={status} disabled={saving} className={detail.governance_status === status ? "active" : ""} onClick={() => void updateGovernance(status)}>{status === "approved" ? <CircleCheck /> : status === "unwanted" ? <CircleAlert /> : <CircleHelp />}{titleCase(status)}</button>)}</div> : <div className="drawer-read-only"><ShieldCheck /> Governance is read-only for organization members.</div>}
      <div className="drawer-tabs">{(["overview", "relationships", "evidence"] as const).map((item) => <button key={item} className={tab === item ? "active" : ""} onClick={() => onTab(item)}>{titleCase(item)}{item === "relationships" && <small>{detail.relationships.length}</small>}{item === "evidence" && <small>{detail.assertions.length}</small>}</button>)}</div>
      <div className="drawer-content">
        {tab === "overview" ? <OverviewTab detail={detail} activities={assetActivities} onOpenAsset={onOpenAsset} onOpenActivity={onOpenActivity} /> : tab === "relationships" ? <RelationshipsTab detail={detail} onOpenAsset={onOpenAsset} /> : <EvidenceTab detail={detail} />}
      </div>
    </>}
  </aside></div>;
}

function OverviewTab({
  detail,
  activities,
  onOpenAsset,
  onOpenActivity,
}: {
  detail: AssetDetail;
  activities: RuntimeActivity[];
  onOpenAsset: (id: string) => void;
  onOpenActivity: (id: string) => void;
}) {
  const assertion = detail.assertions[0];
  const evidenceSummary = inventoryEvidenceSummary(
    assertion.assertion_type,
    detail.relationships.length,
  );
  const hasEntraIdentityContext = detail.assertions.some(
    (item) => item.connector_id === "denali.entra_ai",
  );
  return <div className="detail-stack"><div className="insight-strip"><Sparkles /><div><span>DENALI INSIGHT</span><strong>{evidenceSummary.headline}</strong><p>{evidenceSummary.detail}</p></div></div><DetailSection title="Properties"><div className="property-grid"><Property label="Resource type" value={meta(detail.kind).label} /><Property label="Lifecycle" value={titleCase(detail.lifecycle_state)} /><Property label="Assertion" value={titleCase(assertion.assertion_type)} /><Property label="Confidence" value={`${Math.round(assertion.confidence * 100)}%`} /><Property label="First seen" value={formatTime(detail.first_seen_at)} /><Property label="Last changed" value={formatTime(detail.last_changed_at)} /><Property label="Connector" value={assertion.connector_id} /><Property label="Collection scope" value={assertion.scope_key} /></div></DetailSection>{Object.keys(assertion.attributes).length > 0 && <DetailSection title="Normalized attributes"><div className="attribute-list">{Object.entries(assertion.attributes).map(([key, value]) => <div key={key}><span>{titleCase(key)}</span><AttributeValue value={value} /></div>)}</div></DetailSection>}{detail.kind === "ai_application" && hasEntraIdentityContext && <ApplicationIdentityContext detail={detail} activities={activities} onOpenActivity={onOpenActivity} />}<DetailSection title="Connected system"><div className="relationship-preview">{detail.relationships.slice(0, 5).map((relation) => <RelationshipRow key={relation.id} relation={relation} currentId={detail.id} onOpenAsset={onOpenAsset} />)}</div></DetailSection></div>;
}

function AttributeValue({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") {
    return <strong className="attribute-empty">Not provided</strong>;
  }
  if (typeof value === "boolean") return <strong>{value ? "Yes" : "No"}</strong>;
  if (Array.isArray(value)) {
    if (value.length === 0) return <strong className="attribute-empty">None observed</strong>;
    return <strong className="attribute-values">{value.map((item, index) => <span className="attribute-chip" key={`${String(item)}-${index}`}>{String(item)}</span>)}</strong>;
  }
  if (typeof value === "object") return <strong>{JSON.stringify(value)}</strong>;
  return <strong>{String(value)}</strong>;
}

type ObservedActor = {
  key: string;
  name: string;
  latest: RuntimeActivity;
  count: number;
};

function observedActors(activities: RuntimeActivity[]): ObservedActor[] {
  const actors = new Map<string, ObservedActor>();
  for (const activity of activities) {
    const key = activity.actor_uid ?? activity.actor_name ?? `unknown:${activity.id}`;
    const existing = actors.get(key);
    if (!existing) {
      actors.set(key, {
        key,
        name: activity.actor_name ?? shortKey(activity.actor_uid ?? "Unknown actor"),
        latest: activity,
        count: 1,
      });
      continue;
    }
    existing.count += 1;
    if (activity.occurred_at > existing.latest.occurred_at) existing.latest = activity;
  }
  return [...actors.values()].sort((left, right) => right.latest.occurred_at.localeCompare(left.latest.occurred_at));
}

function ApplicationIdentityContext({
  detail,
  activities,
  onOpenActivity,
}: {
  detail: AssetDetail;
  activities: RuntimeActivity[];
  onOpenActivity: (id: string) => void;
}) {
  const assertion = detail.assertions[0];
  const signIns = observedActors(activities.filter((item) => item.category === "ai_app_sign_in"));
  const changes = observedActors(activities.filter((item) => item.category === "admin_change"));
  const delegatedGrantCount = Number(assertion.attributes.delegated_grant_count ?? 0);
  const consentTypes = Array.isArray(assertion.attributes.delegated_consent_types)
    ? assertion.attributes.delegated_consent_types.map(String)
    : [];
  const tenantWideConsent = consentTypes.includes("AllPrincipals");

  return <DetailSection title="Observed users and changes">
    <div className="identity-context-intro"><Fingerprint /><div><strong>Identity evidence, with its limits</strong><p>Sign-ins prove observed use, not ownership. Directory audit records identify a configuration actor only when Microsoft retained a matching event.</p></div></div>
    <div className="observed-actor-groups">
      <ObservedActorGroup title="People who signed in" empty="No matching sign-ins were observed in the collected window." actors={signIns} onOpenActivity={onOpenActivity} />
      <ObservedActorGroup title="Consent & configuration actors" empty="No matching directory-audit actor was observed in the collected window." actors={changes} onOpenActivity={onOpenActivity} />
    </div>
    {delegatedGrantCount > 0 && changes.length === 0 && <div className="identity-gap-callout"><CircleHelp /><div><strong>{tenantWideConsent ? "Tenant-wide delegated consent is present" : "Delegated OAuth consent is present"}</strong><p>The OAuth grant object does not identify the administrator who granted consent. Denali will name a responsible actor only when a matching Entra directory-audit event supplies one.</p></div></div>}
  </DetailSection>;
}

function ObservedActorGroup({
  title,
  empty,
  actors,
  onOpenActivity,
}: {
  title: string;
  empty: string;
  actors: ObservedActor[];
  onOpenActivity: (id: string) => void;
}) {
  return <div className="observed-actor-group"><h4>{title}</h4>{actors.length === 0 ? <p className="observed-actor-empty">{empty}</p> : actors.slice(0, 8).map((actor) => <button key={actor.key} onClick={() => onOpenActivity(actor.latest.id)}><span className="asset-icon violet"><Fingerprint /></span><span><strong>{actor.name}</strong><small>{actor.count} observed {actor.count === 1 ? "event" : "events"} · latest {formatTime(actor.latest.occurred_at)}</small></span><ChevronRight /></button>)}</div>;
}

function RelationshipsTab({ detail, onOpenAsset }: { detail: AssetDetail; onOpenAsset: (id: string) => void }) {
  const topology = detail.relationships.filter((item) => item.category === "topology");
  const capability = detail.relationships.filter((item) => item.category === "capability");
  return <div className="detail-stack"><div className="relationship-summary"><div><Network /><strong>{topology.length}</strong><span>Topology links</span></div><div><Zap /><strong>{capability.length}</strong><span>Capability links</span></div></div>{capability.length > 0 && <DetailSection title="Capabilities"><p className="section-explainer">Capability means an authorized action or access path. It does not claim prompt influence or observed execution.</p>{capability.map((relation) => <RelationshipRow key={relation.id} relation={relation} currentId={detail.id} onOpenAsset={onOpenAsset} />)}</DetailSection>}<DetailSection title="Topology">{topology.map((relation) => <RelationshipRow key={relation.id} relation={relation} currentId={detail.id} onOpenAsset={onOpenAsset} />)}</DetailSection></div>;
}

function RelationshipRow({ relation, currentId, onOpenAsset }: { relation: Relationship; currentId: string; onOpenAsset: (id: string) => void }) {
  const isSource = relation.source_id === currentId;
  const otherId = isSource ? relation.target_id : relation.source_id;
  const otherKind = isSource ? relation.target_kind : relation.source_kind;
  const otherKey = isSource ? relation.target_natural_key : relation.source_natural_key;
  const itemMeta = meta(otherKind); const Icon = itemMeta.icon;
  return <button className="relationship-row" onClick={() => onOpenAsset(otherId)}><span className={`asset-icon ${itemMeta.color}`}><Icon size={17} /></span><span className="relation-direction">{isSource ? "This resource" : shortKey(otherKey)} <b>{titleCase(relation.kind)}</b> {isSource ? shortKey(otherKey) : "this resource"}</span><span className={`relation-category ${relation.category}`}>{titleCase(relation.category)}</span><ChevronRight size={16} /></button>;
}

function EvidenceTab({ detail }: { detail: AssetDetail }) {
  return <div className="detail-stack"><div className="evidence-principle"><ShieldCheck /><div><strong>Evidence, not recollection</strong><p>Every claim retains its source, locator, observation time, assertion class, and confidence.</p></div></div>{detail.assertions.map((assertion, index) => <DetailSection key={`${assertion.connector_id}-${index}`} title={assertion.display_name}><div className="evidence-card"><div className="evidence-badges"><span>{titleCase(assertion.assertion_type)}</span><span>{Math.round(assertion.confidence * 100)}% confidence</span><span>{assertion.lifecycle_state}</span></div><Property label="Source type" value={assertion.evidence.source_type} /><Property label="Evidence locator" value={assertion.evidence.locator} mono /><Property label="Observed at" value={formatTime(assertion.evidence.observed_at)} /><Property label="Coverage plane" value={assertion.coverage_plane} /><details><summary>Raw evidence payload</summary><pre>{JSON.stringify(assertion.evidence.payload, null, 2)}</pre></details></div></DetailSection>)}</div>;
}

function DetailSection({ title, children }: { title: string; children: React.ReactNode }) { return <section className="detail-section"><h3>{title}</h3>{children}</section>; }
function Property({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) { return <div className={`property ${mono ? "mono" : ""}`}><span>{label}</span><strong>{value}</strong></div>; }

function ErrorState({ message, onRetry, subject = "inventory" }: { message: string; onRetry?: () => void; subject?: string }) { return <div className="state-page"><CircleAlert /><h2>Denali could not load {subject}</h2><p>{message}</p>{onRetry && <button onClick={() => void onRetry()}><RefreshCw />Try again</button>}</div>; }
function LoadingState({ compact = false }: { compact?: boolean }) { return <div className={`loading-state ${compact ? "compact" : ""}`}><Mountain /><span /><p>Mapping the AI system…</p></div>; }

export default App;
