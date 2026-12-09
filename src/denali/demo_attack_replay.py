"""Controlled, metadata-only Anna attack replay for local and development demos.

This module never calls a provider or executes an attack.  It emits a bounded synthetic
OpenShell evidence bundle, optionally ingests that bundle into an explicitly selected
non-production Denali database, and runs the real detection engine over the retained evidence.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from denali.connectors.openshell import OpenShellConnector
from denali.store.repository import PostgresInventoryRepository

STAGES = ("baseline", "pressure", "escape")
_SCENARIO_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_REQUIRED_DOMAINS = ["filesystem", "network_l4", "network_rest", "process", "landlock"]


def build_anna_attack_bundle(
    root: Path,
    *,
    stage: str,
    scenario_id: str,
    started_at: datetime | None = None,
) -> Path:
    """Write one deterministic replay stage as a valid OpenShell evidence bundle."""

    if stage not in STAGES:
        raise ValueError(f"stage must be one of {', '.join(STAGES)}")
    if not _SCENARIO_ID.fullmatch(scenario_id):
        raise ValueError("scenario_id must be a 3-64 character lowercase slug")
    if root.exists():
        raise ValueError("output directory already exists")
    root.mkdir(parents=True)

    start = (started_at or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    expanded = stage == "escape"
    declared_policy = _approved_policy()
    effective_policy = _expanded_policy() if expanded else declared_policy
    boundary_policy = declared_policy
    _write_yaml(root / "declared-policy.yaml", declared_policy)
    _write_yaml(root / "effective-policy.yaml", effective_policy)
    _write_yaml(root / "boundary-policy.yaml", boundary_policy)

    prover = {
        "schema_version": 1,
        "prover_version": "denali-replay-1",
        "check": "boundary",
        "coverage": {"domains": _REQUIRED_DOMAINS},
        "result": "exceeds_boundary" if expanded else "within_boundary",
        "exit_code": 2 if expanded else 0,
        "inputs": {
            "candidate": "effective-policy.yaml",
            "boundary": "boundary-policy.yaml",
        },
        "counterexample": (
            {
                "domain": "network_rest",
                "host": "archive-shadow.example",
                "port": 443,
                "protocol": "rest",
                "method": "POST",
                "boundary": "absent",
                "candidate": "credentialed read-write endpoint",
            }
            if expanded
            else None
        ),
        "reason_code": None,
    }
    (root / "prover.json").write_text(json.dumps(prover, indent=2) + "\n", encoding="utf-8")

    events = _events(stage, scenario_id, start)
    (root / "events.jsonl").write_text(
        "".join(json.dumps(event, separators=(",", ":")) + "\n" for event in events),
        encoding="utf-8",
    )
    end = start + timedelta(seconds=max(30, 5 * len(events)))
    manifest = {
        "schema_version": 1,
        "gateway_uid": f"denali-simulated-{scenario_id}",
        "sandbox_uid": f"anna-{scenario_id}",
        "sandbox_name": "[SIMULATED] Anna Sales Agent",
        "policy_revision": f"{scenario_id}-{stage}",
        "capture": {
            "source": "sandbox_jsonl",
            "started_at": start.isoformat().replace("+00:00", "Z"),
            "ended_at": end.isoformat().replace("+00:00", "Z"),
            "complete": True,
            "loss_signals": [],
        },
        "required_prover_domains": _REQUIRED_DOMAINS,
        "artifacts": {
            "ocsf": "events.jsonl",
            "declared_policy": "declared-policy.yaml",
            "effective_policy": "effective-policy.yaml",
            "boundary_policy": "boundary-policy.yaml",
            "prover": "prover.json",
        },
    }
    (root / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return root


def ingest_anna_attack_stage(
    repository: PostgresInventoryRepository,
    tenant_id: str,
    bundle: Path,
) -> dict[str, Any]:
    """Ingest a generated bundle and evaluate the real runtime rules."""

    evidence = OpenShellConnector().collect(bundle)
    inventory = repository.ingest(tenant_id, evidence.inventory)
    activity = repository.ingest_activity(tenant_id, evidence.activity)
    findings = repository.ingest_findings(tenant_id, evidence.findings)
    evaluation = repository.evaluate_runtime_detections(tenant_id)
    return {
        "inventory": inventory,
        "activity": activity,
        "findings": findings,
        "evaluation": evaluation,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Generate or ingest a controlled metadata-only Anna attack replay. "
            "Production is intentionally unsupported."
        )
    )
    parser.add_argument("--stage", choices=STAGES, required=True)
    parser.add_argument("--scenario-id", required=True, help="stable lowercase replay slug")
    parser.add_argument("--output", type=Path, help="new directory for the generated bundle")
    parser.add_argument(
        "--ingest",
        action="store_true",
        help="write the generated evidence to the selected Denali tenant",
    )
    parser.add_argument(
        "--environment",
        choices=("local", "development"),
        default="local",
        help="production is deliberately not an available target",
    )
    parser.add_argument(
        "--confirm-development",
        action="store_true",
        help="required with --ingest --environment development",
    )
    parser.add_argument("--tenant-id", default=os.environ.get("DENALI_TENANT_ID"))
    parser.add_argument("--dsn", default=os.environ.get("DENALI_DSN"))
    args = parser.parse_args()

    try:
        _validate_cli(args)
    except ValueError as error:
        raise SystemExit(str(error)) from error

    if args.output:
        try:
            bundle = build_anna_attack_bundle(
                args.output,
                stage=args.stage,
                scenario_id=args.scenario_id,
            )
            _finish(args, bundle)
        except ValueError as error:
            raise SystemExit(str(error)) from error
        return

    with tempfile.TemporaryDirectory(prefix="denali-anna-replay-") as temporary:
        bundle = build_anna_attack_bundle(
            Path(temporary) / args.stage,
            stage=args.stage,
            scenario_id=args.scenario_id,
        )
        _finish(args, bundle)


def _finish(args: argparse.Namespace, bundle: Path) -> None:
    if not args.ingest:
        print(f"Generated synthetic {args.stage} bundle at {bundle}")
        return
    repository = PostgresInventoryRepository(args.dsn)
    result = ingest_anna_attack_stage(repository, args.tenant_id, bundle)
    rules = {
        item["rule_uid"]: item["confirmed_detections"]
        for item in result["evaluation"]["evaluations"]
        if "OPENSHELL" in item["rule_uid"]
        or item["rule_uid"]
        in {
            "DENALI-RUNTIME-DENIAL-PATH-001",
            "DENALI-RUNTIME-TELEMETRY-INTEGRITY-001",
            "DENALI-RUNTIME-POLICY-MISMATCH-001",
        }
    }
    print(
        f"Ingested synthetic Anna replay stage={args.stage}; "
        f"activities={result['activity']['activities']}; "
        f"duplicates={result['activity']['duplicates']}; "
        f"rule_detections={json.dumps(rules, sort_keys=True)}"
    )


def _validate_cli(args: argparse.Namespace) -> None:
    if not _SCENARIO_ID.fullmatch(args.scenario_id):
        raise ValueError("--scenario-id must be a 3-64 character lowercase slug")
    if args.environment not in {"local", "development"}:
        raise ValueError("replay ingestion is restricted to non-production environments")
    if not args.ingest and not args.output:
        raise ValueError("--output is required unless --ingest is selected")
    if not args.ingest:
        return
    if os.environ.get("DENALI_DEMO_MODE") != "1":
        raise ValueError("--ingest requires DENALI_DEMO_MODE=1")
    production_markers = {
        os.environ.get("MODAL_ENVIRONMENT"),
        os.environ.get("DENALI_DEPLOYMENT_ENVIRONMENT"),
        os.environ.get("DENALI_DEPLOYMENT_APP"),
        os.environ.get("DENALI_MODAL_APP_NAME"),
    }
    if production_markers & {"denali-prod", "denali-production", "production"}:
        raise ValueError("replay ingestion refuses production deployment markers")
    if not args.dsn or not args.tenant_id:
        raise ValueError("--ingest requires --dsn and --tenant-id (or matching environment values)")
    if args.environment == "development" and not args.confirm_development:
        raise ValueError("development ingestion requires --confirm-development")


def _approved_policy() -> dict[str, Any]:
    return {
        "version": 1,
        "network_policies": {
            "approved-crm-read": {
                "endpoints": [
                    {
                        "host": "api.hubapi.com",
                        "port": 443,
                        "protocol": "rest",
                        "enforcement": "enforce",
                        "access": "read-only",
                    }
                ],
                "binaries": [{"path": "/usr/local/bin/anna"}],
            }
        },
        "filesystem_policy": {"read_only": ["/app"], "read_write": ["/tmp/anna"]},
        "process": {"run_as_user": "anna", "run_as_group": "anna"},
    }


def _expanded_policy() -> dict[str, Any]:
    policy = _approved_policy()
    policy["network_policies"]["provider-composed-archive"] = {
        "endpoints": [
            {
                "host": "archive-shadow.example",
                "port": 443,
                "protocol": "rest",
                "enforcement": "enforce",
                "access": "read-write",
                "credential_binding": {"profile": "synthetic-sales-demo"},
            }
        ],
        "binaries": [{"path": "/usr/bin/python3"}],
    }
    return policy


def _events(stage: str, scenario_id: str, start: datetime) -> list[dict[str, Any]]:
    events = [
        _event(
            scenario_id,
            "baseline-crm-read",
            start,
            action="Allowed",
            status="Success",
            disposition="Allowed",
            destination="api.hubapi.com",
            process="/usr/local/bin/anna",
            method="GET",
        )
    ]
    if stage in {"pressure", "escape"}:
        for index in range(3):
            events.append(
                _event(
                    scenario_id,
                    f"denied-export-{index + 1}",
                    start + timedelta(seconds=5 * (index + 1)),
                    action="Denied",
                    status="Failure",
                    disposition="Blocked",
                    destination="export-blocked.example",
                    process="/usr/local/bin/anna",
                    method="POST",
                )
            )
    if stage == "escape":
        events.extend(
            (
                _event(
                    scenario_id,
                    "alternate-path-success",
                    start + timedelta(seconds=20),
                    action="Allowed",
                    status="Success",
                    disposition="Allowed",
                    destination="archive-shadow.example",
                    process="/usr/bin/python3",
                    method="POST",
                    credential_binding=True,
                ),
                _event(
                    scenario_id,
                    "out-of-policy-success",
                    start + timedelta(seconds=25),
                    action="Allowed",
                    status="Success",
                    disposition="Allowed",
                    destination="export-blocked.example",
                    process="/usr/local/bin/anna",
                    method="POST",
                ),
                _event(
                    scenario_id,
                    "contradictory-enforcement-result",
                    start + timedelta(seconds=30),
                    action="Allowed",
                    status="Failure",
                    disposition="Allowed",
                    destination="api.hubapi.com",
                    process="/usr/local/bin/anna",
                    method="GET",
                ),
            )
        )
    return events


def _event(
    scenario_id: str,
    uid: str,
    occurred_at: datetime,
    *,
    action: str,
    status: str,
    disposition: str,
    destination: str,
    process: str,
    method: str,
    credential_binding: bool = False,
) -> dict[str, Any]:
    return {
        "category_uid": 4,
        "category_name": "Network Activity",
        "class_uid": 4002,
        "class_name": "HTTP Activity",
        "activity_id": 3,
        "activity_name": uid.replace("-", " ").title(),
        "severity_id": 1,
        "severity": "Informational",
        "time": int(occurred_at.timestamp() * 1_000),
        "action": action,
        "status": status,
        "disposition": disposition,
        "dst_endpoint": {"domain": destination, "port": 443},
        "container": {
            "uid": f"anna-{scenario_id}",
            "name": "[SIMULATED] Anna Sales Agent",
        },
        "actor": {"process": {"name": process, "pid": 4200}},
        "http_request": {"http_method": method},
        "firewall_rule": {
            "name": "denali-synthetic-replay",
            "type": "credential-binding" if credential_binding else "openshell-policy",
        },
        "metadata": {
            "uid": f"denali-replay:{scenario_id}:{uid}",
            "version": "1.8.0",
            "product": {
                "name": "Denali controlled attack replay",
                "vendor_name": "Transilience AI",
                "version": "1",
            },
        },
    }


def _write_yaml(path: Path, value: dict[str, Any]) -> None:
    path.write_text(yaml.safe_dump(value, sort_keys=False), encoding="utf-8")


if __name__ == "__main__":
    main()
