"""Durable analyst investigation case contracts.

Investigations are case-management records over detections. They do not change a
detection's evidence-backed conclusion, create an incident, or authorize a
provider action.
"""

from __future__ import annotations

from typing import Final

INVESTIGATION_STATUSES: Final = ("open", "in_progress", "monitoring", "closed")
INVESTIGATION_PRIORITIES: Final = ("critical", "high", "medium", "low")
MAX_SUPPORTING_DETECTIONS: Final = 50
MAX_INVESTIGATION_EVENTS: Final = 200


class InvestigationConflictError(ValueError):
    """The requested case mutation conflicts with durable case state."""


def default_priority(severity: object) -> str:
    """Map a detection severity to a bounded triage priority without upgrading it."""

    normalized = str(severity)
    return normalized if normalized in INVESTIGATION_PRIORITIES else "medium"
