
import json
import re
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field

from app.services.hackmyagent import (
    run_security_scan,
    build_compact_response,
    HackMyAgentError,
    REPORT_DIR,
    summarize_findings,
    classify_checks,
)
from app.config import LIVE_ASSESSMENTS_ENABLED, PUBLIC_DEMO_MODE

router = APIRouter(
    prefix="/api/assessments",
    tags=["Security Assessments"],
)


class AssessmentRequest(BaseModel):
    target_path: str = Field(
        default="target-demo",
        min_length=1,
        max_length=260,
    )


ASSESSMENT_ID_PATTERN = re.compile(r"^\d{8}T\d{12}Z$")
PUBLIC_DEMO_ASSESSMENT_ID = "20261229T091439429298Z"
PUBLIC_DEMO_PATH = Path(__file__).resolve().parents[1] / "data" / "verified_demo_assessment.json"


def _validate_assessment_id(assessment_id: str) -> None:
    if not ASSESSMENT_ID_PATTERN.fullmatch(assessment_id):
        raise HTTPException(status_code=400, detail="Invalid assessment ID.")


def _load_assessment(assessment_id: str) -> dict[str, Any]:
    _validate_assessment_id(assessment_id)
    if PUBLIC_DEMO_MODE and assessment_id == PUBLIC_DEMO_ASSESSMENT_ID:
        try:
            saved = json.loads(PUBLIC_DEMO_PATH.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                return saved
        except (OSError, json.JSONDecodeError):
            raise HTTPException(status_code=500, detail="The demo assessment is unavailable.")

    report_path = REPORT_DIR / f"assessment-{assessment_id}.json"
    try:
        resolved = report_path.resolve(strict=True)
        reports_root = REPORT_DIR.resolve(strict=True)
    except (OSError, RuntimeError):
        raise HTTPException(status_code=404, detail="Assessment not found.")

    if resolved.parent != reports_root or resolved.suffix != ".json":
        raise HTTPException(status_code=404, detail="Assessment not found.")

    try:
        saved = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise HTTPException(status_code=500, detail="Could not read assessment report.")
    if not isinstance(saved, dict):
        raise HTTPException(status_code=500, detail="Assessment report is malformed.")
    return saved


def _dashboard_summary(saved: dict[str, Any]) -> dict[str, Any]:
    summary = saved.get("summary")
    raw_report = saved.get("raw_report")

    if isinstance(summary, dict) and "finding_counts" in summary:
        finding_counts = dict(summary.get("finding_counts") or {})
        finding_counts.pop("unevidenced_checks", None)
        evidence_quality = summary.get("evidence_quality")
        if evidence_quality is None and isinstance(raw_report, dict):
            coverage = raw_report.get("coverage")
            coverage = coverage if isinstance(coverage, dict) else {}
            unevidenced = coverage.get("unevidencedFailures")
            if isinstance(unevidenced, int) and not isinstance(unevidenced, bool):
                unevidenced_reported = max(0, unevidenced)
            else:
                unevidenced_reported = None
            evidence_quality = {
                "unevidenced_failures_reported": unevidenced_reported,
                "source": "coverage.unevidencedFailures",
                "individual_entries_identified": False,
                "is_independent_metric": True,
            }
        external_scanner = summary.get("external_scanner")
        if not isinstance(external_scanner, dict):
            external_scanner = {
                "name": "HackMyAgent",
                "score": summary.get("scanner_score"),
                "raw_score": summary.get("raw_score"),
                "verdict": summary.get("scanner_verdict"),
            }
        return {
            "assessment_id": saved.get("assessment_id"),
            "created_at": saved.get("created_at"),
            "target": saved.get("target"),
            "scanner": saved.get("scanner"),
            "scanner_exit_code": saved.get("scanner_exit_code"),
            "finding_counts": finding_counts,
            "severity_counts": summary.get("severity_counts", {}),
            "risk_assessment": summary.get("risk_assessment"),
            "confidence": summary.get("confidence"),
            "coverage": summary.get("coverage"),
            "evidence_quality": evidence_quality,
            "external_scanner": external_scanner,
            "important_recommendations": summary.get("important_recommendations", []),
            "is_sample": saved.get("is_sample", False),
        }

    if isinstance(raw_report, dict):
        normalized = summarize_findings(raw_report)
        return {
            "assessment_id": saved.get("assessment_id"),
            "created_at": saved.get("created_at"),
            "target": saved.get("target"),
            "scanner": saved.get("scanner") or "HackMyAgent",
            "scanner_exit_code": saved.get("scanner_exit_code"),
            **normalized,
        }

    raise HTTPException(status_code=500, detail="Assessment summary is unavailable.")


def _finding_details(saved: dict[str, Any]) -> list[dict[str, Any]]:
    public_findings = saved.get("findings")
    if isinstance(public_findings, list):
        details: list[dict[str, Any]] = []
        for item in public_findings:
            if isinstance(item, dict):
                details.append(item)
        return details

    raw_report = saved.get("raw_report")
    if not isinstance(raw_report, dict):
        return []

    entries = raw_report.get("allFindings")
    if not isinstance(entries, list):
        entries = raw_report.get("findings")
    if not isinstance(entries, list):
        return []

    suppressed_ids = set()
    coverage = raw_report.get("coverage")
    if isinstance(coverage, dict):
        suppressed = coverage.get("suppressedFailures")
        if isinstance(suppressed, list):
            for item in suppressed:
                if isinstance(item, dict) and item.get("checkId"):
                    suppressed_ids.add(str(item["checkId"]))

    details: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("checkId") or "").strip()
        if check_id:
            if check_id in seen_ids:
                continue
            seen_ids.add(check_id)

        if check_id and check_id in suppressed_ids:
            status = "suppressed"
        elif item.get("notApplicable") is not None:
            status = "not_applicable"
        elif item.get("passed") is True:
            status = "passed"
        elif item.get("passed") is False:
            status = "active"
        else:
            status = "unknown"

        details.append({
            "check_id": check_id or None,
            "name": item.get("name"),
            "severity": item.get("severity"),
            "category": item.get("category"),
            "status": status,
            "description": item.get("description"),
            "guidance": item.get("guidance"),
            "message": item.get("message"),
        })
    return details


@router.get("/history")
def assessment_history():
    assessments = []
    if PUBLIC_DEMO_MODE:
        try:
            saved = json.loads(PUBLIC_DEMO_PATH.read_text(encoding="utf-8"))
            summary = _dashboard_summary(saved)
            risk = summary.get("risk_assessment") or {}
            confidence = summary.get("confidence") or {}
            coverage = summary.get("coverage") or {}
            findings = summary.get("finding_counts") or {}
            assessments.append({
                "assessment_id": PUBLIC_DEMO_ASSESSMENT_ID,
                "created_at": saved.get("created_at"),
                "target": "verified-demo-target",
                "risk_score": risk.get("score"),
                "risk_rating": risk.get("rating"),
                "confidence_score": confidence.get("score"),
                "coverage_percentage": coverage.get("coverage_percentage"),
                "total_checks": findings.get("total_checks"),
                "is_sample": True,
            })
        except (OSError, json.JSONDecodeError, HTTPException):
            return assessments
        return assessments

    try:
        reports_root = REPORT_DIR.resolve(strict=True)
    except (OSError, RuntimeError):
        return []

    assessments = []
    try:
        report_paths = sorted(
            reports_root.glob("assessment-*.json"),
            key=lambda path: path.name,
            reverse=True,
        )
    except OSError:
        raise HTTPException(status_code=500, detail="Could not list assessments.")

    for report_path in report_paths:
        try:
            saved = json.loads(report_path.read_text(encoding="utf-8"))
            if not isinstance(saved, dict):
                continue
            summary = _dashboard_summary(saved)
            risk = summary.get("risk_assessment") or {}
            confidence = summary.get("confidence") or {}
            coverage = summary.get("coverage") or {}
            findings = summary.get("finding_counts") or {}
            assessments.append({
                "assessment_id": summary.get("assessment_id"),
                "created_at": summary.get("created_at"),
                "target": summary.get("target"),
                "risk_score": risk.get("score"),
                "risk_rating": risk.get("rating"),
                "confidence_score": confidence.get("score"),
                "coverage_percentage": coverage.get("coverage_percentage"),
                "total_checks": findings.get("total_checks"),
            })
        except (OSError, json.JSONDecodeError, HTTPException):
            continue
    return assessments


@router.get("/{assessment_id}")
def get_assessment(assessment_id: str):
    saved = _load_assessment(assessment_id)
    summary = _dashboard_summary(saved)
    return {
        "assessment": summary,
        "findings": _finding_details(saved),
    }


@router.get("/{assessment_id}/download")
def download_assessment(assessment_id: str):
    saved = _load_assessment(assessment_id)
    summary = _dashboard_summary(saved)
    export = {
        "assessment_id": saved.get("assessment_id"),
        "created_at": saved.get("created_at"),
        "target": saved.get("target"),
        "scanner": saved.get("scanner"),
        "scanner_exit_code": saved.get("scanner_exit_code"),
        "summary": summary,
        "findings": _finding_details(saved),
    }
    content = json.dumps(export, indent=2, ensure_ascii=False).encode("utf-8")
    return Response(
        content=content,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="artemis-{assessment_id}.json"',
        },
    )


@router.post("")
def create_assessment(request: AssessmentRequest):
    if not LIVE_ASSESSMENTS_ENABLED:
        raise HTTPException(
            status_code=503,
            detail="Live assessments are disabled in public demo mode.",
        )

    try:
        result = run_security_scan(request.target_path)
        return build_compact_response(result)

    except HackMyAgentError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )
