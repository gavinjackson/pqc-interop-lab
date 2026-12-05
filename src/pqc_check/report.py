"""Versioned, reconciled console, JSON, JUnit, and HTML reporting."""

from __future__ import annotations

import copy
import hashlib
import html
import json
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = "1.2"
STATUSES = ("PASS", "FAIL", "UNSUPPORTED", "INCONCLUSIVE")


class ReportError(ValueError):
    """Raised when report data or summary counts are inconsistent."""


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    target: str
    service: str
    client: str
    client_version: str
    policy: str
    policy_version: str
    expected: str
    observed: str
    key_exchange: str | None
    authentication: str | None
    protocol: str | None
    cipher: str | None
    status: str
    reason: str
    evidence_sources: tuple[str, ...] | list[str]
    # Phase 2 capture evidence: explicit nulls when a case has no pcap
    # (capture disabled or failed), never silently absent.
    pcap_path: str | None = None
    pcap_sha256: str | None = None
    traffic_bytes: dict[str, Any] | None = None
    # None unless the case attempted TLS 1.3 session resumption
    # (options.resume); True/False from the final connection's
    # session-reuse line. Schema 1.2.
    resumed: bool | None = None

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ReportError(f"unknown result status: {self.status}")

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["evidence_sources"] = list(self.evidence_sources)
        return value


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def build_report(
    results: Iterable[CaseResult],
    run_id: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    rows = [result.to_dict() for result in results]
    counts = {status.lower(): sum(row["status"] == status for row in rows) for status in STATUSES}
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id or str(uuid.uuid4()),
        "timestamp": timestamp or _utc_now(),
        "summary": {"total": len(rows), **counts},
        "results": rows,
    }


def summary_counts(results: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "total": len(results),
        **{status.lower(): sum(row.get("status") == status for row in results) for status in STATUSES},
    }


def summary_line(summary: dict[str, int]) -> str:
    return " ".join(
        f"{key}={summary[key]}" for key in ("total", "pass", "fail", "unsupported", "inconclusive")
    )


def validate_report(report: dict[str, Any], schema_path: str | Path | None = None) -> None:
    """Validate reconciliation invariants, then the JSON Schema when given.

    Rejects with ReportError (a ValueError) on any schema or count problem;
    an invalid report never reaches renderers or artifact writers.
    """
    if schema_path is not None:
        try:
            import jsonschema
        except ImportError as error:  # pragma: no cover - environment guard
            raise ReportError(f"jsonschema is required for schema validation: {error}") from error
        try:
            schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ReportError(f"cannot read report schema {schema_path}: {error}") from error
        try:
            jsonschema.Draft202012Validator(schema).validate(report)
        except jsonschema.ValidationError as error:
            raise ReportError(f"report failed schema validation: {error.message}") from error
    if report.get("schema_version") != SCHEMA_VERSION:
        raise ReportError(f"schema_version must be {SCHEMA_VERSION}")
    results = report.get("results")
    if not isinstance(results, list) or any(not isinstance(row, dict) for row in results):
        raise ReportError("results must be an array of objects")
    if any(row.get("status") not in STATUSES for row in results):
        raise ReportError("results contain an unknown status")
    if report.get("summary") != summary_counts(results):
        raise ReportError("summary does not reconcile with result statuses")


def render_console(report: dict[str, Any]) -> str:
    validate_report(report)
    lines = []
    for row in report["results"]:
        parts = [
            f"case={row['case_id']}",
            f"target={row['target']}",
            f"client={row['client']}",
            f"policy={row['policy']}",
            f"kex={row['key_exchange'] or 'unknown'}",
            f"status={row['status']}",
            f"reason={row['reason']}",
        ]
        traffic = row.get("traffic_bytes")
        if traffic:
            parts.append(
                f"bytes={traffic['client_to_server']['total']}"
                f"/{traffic['server_to_client']['total']}")
        if row.get("resumed") is not None:
            parts.append(f"resumed={'yes' if row['resumed'] else 'no'}")
        lines.append(" ".join(parts))
    lines.append(f"SUMMARY {summary_line(report['summary'])}")
    return "\n".join(lines) + "\n"


def render_junit(report: dict[str, Any]) -> ET.ElementTree:
    validate_report(report)
    summary = report["summary"]
    suite = ET.Element(
        "testsuite",
        {
            "name": "pqc-interop-lab",
            "tests": str(summary["total"]),
            "failures": str(summary["fail"]),
            "errors": "0",
            "skipped": str(summary["unsupported"] + summary["inconclusive"]),
            "timestamp": report["timestamp"],
        },
    )
    for row in report["results"]:
        case = ET.SubElement(
            suite,
            "testcase",
            {
                "classname": f"{row['service']}.{row['client']}",
                "name": f"{row['case_id']} {row['policy']}",
                "time": "0",
            },
        )
        if row["status"] == "FAIL":
            ET.SubElement(case, "failure", {"message": row["reason"]}).text = row["reason"]
        elif row["status"] in {"UNSUPPORTED", "INCONCLUSIVE"}:
            ET.SubElement(case, "skipped", {"message": f"{row['status']}: {row['reason']}"})
        ET.SubElement(case, "system-out").text = "\n".join(row["evidence_sources"])
    ET.indent(suite, space="  ")
    return ET.ElementTree(suite)


def render_html(report: dict[str, Any]) -> str:
    validate_report(report)
    headers = ("Case", "Target", "Client", "Policy", "Key exchange", "Status", "Reason")
    rows = []
    for row in report["results"]:
        values = (
            row["case_id"], row["target"], row["client"], row["policy"],
            row["key_exchange"] or "unknown", row["status"], row["reason"],
        )
        cells = "".join(f"<td>{html.escape(str(value))}</td>" for value in values)
        rows.append(f'<tr class="{row["status"].lower()}">{cells}</tr>')
    heading = "".join(f"<th>{html.escape(value)}</th>" for value in headers)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>PQC interoperability report</title>
<style>body{{font-family:sans-serif;margin:2rem}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:.5rem;text-align:left}}.pass{{background:#e7f6e7}}.fail{{background:#fde8e8}}.unsupported,.inconclusive{{background:#fff4d6}}</style></head>
<body><h1>PQC interoperability report</h1><p>Run: {html.escape(report['run_id'])}<br>Timestamp: {html.escape(report['timestamp'])}</p>
<p id="summary">SUMMARY {html.escape(summary_line(report['summary']))}</p>
<table><thead><tr>{heading}</tr></thead><tbody>{''.join(rows)}</tbody></table></body></html>
"""


def semantic_digest(report: dict[str, Any]) -> str:
    validate_report(report)
    semantic = copy.deepcopy(report)
    semantic.pop("run_id", None)
    semantic.pop("timestamp", None)
    for row in semantic["results"]:
        row.pop("evidence_sources", None)
        # Capture evidence is excluded: byte counts vary between runs
        # (retransmissions, timing) and verdicts must not depend on them.
        row.pop("pcap_path", None)
        row.pop("pcap_sha256", None)
        row.pop("traffic_bytes", None)
    canonical = json.dumps(semantic, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def write_reports(report: dict[str, Any], directory: str | Path) -> list[Path]:
    validate_report(report)
    output = Path(directory)
    output.mkdir(parents=True, exist_ok=True)
    paths = {
        "results.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "report.html": render_html(report),
        "console.txt": render_console(report),
    }
    written = []
    for name, content in paths.items():
        path = output / name
        path.write_text(content, encoding="utf-8")
        written.append(path)
    junit = output / "junit.xml"
    render_junit(report).write(junit, encoding="utf-8", xml_declaration=True)
    written.append(junit)
    return written
