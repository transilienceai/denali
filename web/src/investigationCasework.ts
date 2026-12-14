import type {
  InvestigationEvent,
  InvestigationPriority,
  InvestigationStatus,
  RuntimeDetection,
  RuntimeInvestigation,
  RuntimeInvestigationDetail,
} from "./types.ts";

export type InvestigationFilters = {
  query: string;
  status: InvestigationStatus | "all";
  priority: InvestigationPriority | "all";
  ownership: "all" | "assigned" | "unassigned";
};

export function filterInvestigations(
  investigations: RuntimeInvestigation[],
  filters: InvestigationFilters,
): RuntimeInvestigation[] {
  const query = filters.query.trim().toLowerCase();
  return investigations.filter((item) => {
    const searchable = [
      item.title,
      item.summary,
      item.primary_detection_title,
      item.primary_detection_rule_uid,
    ].join(" ").toLowerCase();
    const ownershipMatches = filters.ownership === "all"
      || (filters.ownership === "assigned" && item.owner_user_id !== null)
      || (filters.ownership === "unassigned" && item.owner_user_id === null);
    return (!query || searchable.includes(query))
      && (filters.status === "all" || item.status === filters.status)
      && (filters.priority === "all" || item.priority === filters.priority)
      && ownershipMatches;
  });
}

export function activeInvestigationForDetection(
  investigations: RuntimeInvestigation[],
  detectionId: string,
): RuntimeInvestigation | null {
  return investigations.find(
    (item) => item.primary_detection_id === detectionId && item.status !== "closed",
  ) ?? null;
}

export function availableSupportingDetections(
  detections: RuntimeDetection[],
  investigation: RuntimeInvestigationDetail,
): RuntimeDetection[] {
  const linked = new Set([
    investigation.primary_detection.id,
    ...investigation.supporting_detections.map((item) => item.id),
  ]);
  return detections.filter((item) => !linked.has(item.id));
}

function detailString(event: InvestigationEvent, key: string): string | null {
  const value = event.details[key];
  return typeof value === "string" && value ? value : null;
}

function detailStrings(event: InvestigationEvent, key: string): string[] {
  const value = event.details[key];
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function words(value: string | null): string {
  return value ? value.replaceAll("_", " ") : "unassigned";
}

export function investigationEventPresentation(event: InvestigationEvent): {
  title: string;
  detail: string;
} {
  if (event.event_type === "created") {
    return {
      title: "Case opened",
      detail: `Started as ${words(detailString(event, "status"))} with ${words(detailString(event, "priority"))} priority.`,
    };
  }
  if (event.event_type === "status_changed") {
    return {
      title: "Status changed",
      detail: `${words(detailString(event, "from"))} → ${words(detailString(event, "to"))}`,
    };
  }
  if (event.event_type === "priority_changed") {
    return {
      title: "Priority changed",
      detail: `${words(detailString(event, "from"))} → ${words(detailString(event, "to"))}`,
    };
  }
  if (event.event_type === "owner_changed") {
    return {
      title: "Ownership changed",
      detail: detailString(event, "to") ? "Assigned to the acting analyst." : "Returned to the unassigned queue.",
    };
  }
  if (event.event_type === "case_content_updated") {
    const fields = detailStrings(event, "fields").map(words);
    return {
      title: "Case details updated",
      detail: fields.length ? `Updated ${fields.join(" and ")}.` : "Case content changed.",
    };
  }
  return {
    title: "Supporting detection linked",
    detail: "An exact tenant-owned detection was added to this evidence set.",
  };
}
