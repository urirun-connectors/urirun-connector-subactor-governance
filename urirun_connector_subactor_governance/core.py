"""Pure, fail-closed governance handlers for Subactor remediation planning."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import urirun

CONNECTOR_ID = "subactor-governance"
PROJECT_ID = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$")
CORRELATION_ID = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,191}$")
PLAN_HASH = re.compile(r"^[a-f0-9]{64}$")
EFFECT_FIELDS = (
    "planfile_writes",
    "infrastructure_mutations",
    "vault_lease_requests",
    "uri_executions",
)

audit = urirun.connector("subactor-governance-audit", scheme="audit")
simulation = urirun.connector("subactor-governance-simulation", scheme="simulation")


def _valid_identifier(value: str, pattern: re.Pattern[str], field: str) -> str:
    normalized = str(value or "").strip()
    if not pattern.fullmatch(normalized):
        raise ValueError(f"invalid_{field}")
    return normalized


def _zero_effects(values: dict[str, int]) -> dict[str, int]:
    normalized: dict[str, int] = {}
    for field in EFFECT_FIELDS:
        value = values[field]
        if isinstance(value, bool) or not isinstance(value, int) or value != 0:
            raise ValueError(f"{field}_must_equal_zero")
        normalized[field] = value
    return normalized


def _receipt(document: dict[str, Any]) -> str:
    canonical = json.dumps(document, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@simulation.handler(
    "simulation://remediation/command/run",
    isolated=True,
    meta={"label": "Validate a zero-side-effect remediation simulation"},
)
def simulate_remediation(
    project_id: str,
    plan_hash: str = "",
    planfile_writes: int = 0,
    infrastructure_mutations: int = 0,
    vault_lease_requests: int = 0,
    uri_executions: int = 0,
) -> dict[str, Any]:
    try:
        project = _valid_identifier(project_id, PROJECT_ID, "project_id")
        normalized_hash = str(plan_hash or "").strip().lower()
        if normalized_hash and not PLAN_HASH.fullmatch(normalized_hash):
            raise ValueError("invalid_plan_hash")
        effects = _zero_effects({
            "planfile_writes": planfile_writes,
            "infrastructure_mutations": infrastructure_mutations,
            "vault_lease_requests": vault_lease_requests,
            "uri_executions": uri_executions,
        })
    except ValueError as exc:
        return urirun.fail(str(exc), connector=CONNECTOR_ID, scheme="simulation")

    evidence = {"project_id": project, "plan_hash": normalized_hash or None, "effects": effects}
    return urirun.ok(
        connector=CONNECTOR_ID,
        scheme="simulation",
        mode="read_only",
        executable=False,
        evidence=evidence,
        receipt_sha256=_receipt(evidence),
    )


@audit.handler(
    "audit://remediation/command/append",
    isolated=True,
    meta={"label": "Create a bounded remediation planning audit receipt"},
)
def append_remediation_audit(
    project_id: str,
    correlation_id: str,
    plan_hash: str = "",
    source: str = "deterministic",
    mutations: int = 0,
) -> dict[str, Any]:
    try:
        project = _valid_identifier(project_id, PROJECT_ID, "project_id")
        correlation = _valid_identifier(correlation_id, CORRELATION_ID, "correlation_id")
        normalized_hash = str(plan_hash or "").strip().lower()
        if normalized_hash and not PLAN_HASH.fullmatch(normalized_hash):
            raise ValueError("invalid_plan_hash")
        if source not in {"deterministic", "llm_validated", "llm_fallback"}:
            raise ValueError("invalid_source")
        if isinstance(mutations, bool) or not isinstance(mutations, int) or mutations != 0:
            raise ValueError("mutations_must_equal_zero")
    except ValueError as exc:
        return urirun.fail(str(exc), connector=CONNECTOR_ID, scheme="audit")

    evidence = {
        "event": "autonomy.remediation.plan.created",
        "project_id": project,
        "correlation_id": correlation,
        "plan_hash": normalized_hash or None,
        "source": source,
        "mutations": 0,
    }
    return urirun.ok(
        connector=CONNECTOR_ID,
        scheme="audit",
        recorded=True,
        evidence=evidence,
        receipt_sha256=_receipt(evidence),
        durable_envelope="urirun_execution_record",
    )


@audit.handler("audit://remediation/doctor/query/report", isolated=True, meta={"label": "Audit receipt readiness"})
def audit_doctor() -> dict[str, Any]:
    return urirun.ok(connector=CONNECTOR_ID, scheme="audit", status="ready", external=False)


@simulation.handler("simulation://remediation/doctor/query/report", isolated=True, meta={"label": "Simulation readiness"})
def simulation_doctor() -> dict[str, Any]:
    return urirun.ok(connector=CONNECTOR_ID, scheme="simulation", status="ready", external=False)


def bindings() -> dict[str, Any]:
    merged = dict(audit.bindings()["bindings"])
    merged.update(simulation.bindings()["bindings"])
    return {"version": "urirun.bindings.v2", "bindings": merged}
