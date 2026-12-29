
import json
import os
import shutil
import subprocess

from pathlib import Path
from datetime import datetime, timezone
from typing import Any


# SentinelAI project directory
PROJECT_ROOT = Path(__file__).resolve().parents[3]

# HackMyAgent installation
NODE_EXE = shutil.which("node") or r"C:\Program Files\nodejs\node.exe"

APPDATA = Path(os.environ.get("APPDATA", Path.home() / "AppData/Roaming"))

CLI_JS = Path(
    os.environ.get(
        "HACKMYAGENT_CLI",
        str(APPDATA / "npm/node_modules/hackmyagent/dist/cli.js")
    )
)

# Only this directory and its subdirectories are allowed initially.
ALLOWED_TARGET = PROJECT_ROOT / "target-demo"

REPORT_DIR = PROJECT_ROOT / "reports"

TIMEOUT_SECONDS = 120


class HackMyAgentError(Exception):
    pass


def validate_target(target_path: str) -> Path:
    """Restrict scanning to the approved local demo directory."""

    try:
        allowed = ALLOWED_TARGET.resolve(strict=True)
        target = (PROJECT_ROOT / target_path).resolve(strict=True)
    except (OSError, RuntimeError):
        raise HackMyAgentError("Target directory does not exist.")

    if not allowed.is_dir():
        raise HackMyAgentError("Approved target directory is missing.")

    if not target.is_dir():
        raise HackMyAgentError("Target must be a directory.")

    if target != allowed and allowed not in target.parents:
        raise HackMyAgentError(
            "Scanning outside the approved target directory is prohibited."
        )

    return target


SEVERITY_WEIGHTS = {
    "critical": 40,
    "high": 25,
    "medium": 12,
    "low": 5,
    "informational": 1,
}

SEVERITY_ALIASES = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "informational",
    "informational": "informational",
    "none": "unknown",
}


def _safe_text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    return ""


def _normalize_severity(value: Any) -> str:
    text = _safe_text(value).lower()
    return SEVERITY_ALIASES.get(text, "unknown")


def _entry_key(entry: Any) -> tuple[str, str, str, str]:
    if not isinstance(entry, dict):
        return ("malformed", "", "", repr(entry))

    check_id = _safe_text(entry.get("checkId"))
    name = _safe_text(entry.get("name"))
    category = _safe_text(entry.get("category"))
    if check_id:
        return ("checkId", check_id, "", "")
    return ("content", name, category, repr(entry))


def _explicit_suppression(entry: dict[str, Any], suppressed_ids: set[str]) -> bool:
    check_id = _safe_text(entry.get("checkId"))
    if check_id and check_id in suppressed_ids:
        return True
    if entry.get("suppressed") is True:
        return True
    suppression = entry.get("suppression")
    if isinstance(suppression, dict) and bool(suppression):
        return True
    return False


def classify_checks(report: dict[str, Any]) -> dict[str, Any]:
    """Classify HackMyAgent entries without changing or inferring scanner evidence."""
    coverage = report.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}

    suppressed_entries = coverage.get("suppressedFailures", [])
    suppressed_ids: set[str] = set()
    if isinstance(suppressed_entries, list):
        for entry in suppressed_entries:
            if isinstance(entry, dict):
                check_id = _safe_text(entry.get("checkId"))
                if check_id:
                    suppressed_ids.add(check_id)

    entries: list[Any] = []
    all_findings = report.get("allFindings")
    if isinstance(all_findings, list):
        entries.extend(all_findings)
    findings = report.get("findings")
    if isinstance(findings, list):
        entries.extend(findings)

    unique_entries: dict[tuple[str, str, str, str], dict[str, Any] | Any] = {}
    for entry in entries:
        key = _entry_key(entry)
        if key not in unique_entries:
            unique_entries[key] = entry

    # Suppressed failures are separately evidenced by HackMyAgent coverage data
    # even if they are absent from allFindings/findings.
    if isinstance(suppressed_entries, list):
        for entry in suppressed_entries:
            if isinstance(entry, dict):
                key = _entry_key(entry)
                if key not in unique_entries:
                    unique_entries[key] = entry

    counts = {
        "passed": 0,
        "active": 0,
        "suppressed": 0,
        "not_applicable": 0,
        "unknown": 0,
    }
    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }
    unknown_severity_count = 0
    active_findings: list[dict[str, Any]] = []
    suppressed_findings: list[dict[str, Any]] = []
    passed_findings: list[dict[str, Any]] = []
    not_applicable_findings: list[dict[str, Any]] = []
    unknown_entries: list[dict[str, Any]] = []

    for entry in unique_entries.values():
        if not isinstance(entry, dict):
            counts["unknown"] += 1
            unknown_entries.append({"reason": "Malformed or non-object scanner entry"})
            continue

        if _explicit_suppression(entry, suppressed_ids):
            counts["suppressed"] += 1
            suppressed_findings.append(entry)
            continue

        not_applicable = entry.get("notApplicable")
        if not_applicable is not None and (
            isinstance(not_applicable, dict) or not_applicable is True
        ):
            counts["not_applicable"] += 1
            not_applicable_findings.append(entry)
            continue

        passed = entry.get("passed")
        if passed is True:
            counts["passed"] += 1
            passed_findings.append(entry)
            continue

        if passed is False:
            counts["active"] += 1
            severity = _normalize_severity(entry.get("severity"))
            if severity in severity_counts:
                severity_counts[severity] += 1
            else:
                unknown_severity_count += 1
            active_findings.append(entry)
            continue

        counts["unknown"] += 1
        unknown_entries.append(entry)

    finding_counts = {
        "total_checks": len(unique_entries),
        "passed_checks": counts["passed"],
        "active_findings": counts["active"],
        "suppressed_findings": counts["suppressed"],
        "not_applicable_checks": counts["not_applicable"],
        "unknown_checks": counts["unknown"],
    }

    return {
        "finding_counts": finding_counts,
        "severity_counts": severity_counts,
        "unknown_severity_count": unknown_severity_count,
        "active_findings": active_findings,
        "passed_findings": passed_findings,
        "suppressed_findings": suppressed_findings,
        "not_applicable_findings": not_applicable_findings,
        "unknown_entries": unknown_entries,
    }


def calculate_risk(classification: dict[str, Any]) -> dict[str, Any]:
    active = classification["active_findings"]
    score = 0
    for finding in active:
        if not isinstance(finding, dict):
            continue
        severity = _normalize_severity(finding.get("severity"))
        score += SEVERITY_WEIGHTS.get(severity, 0)
    score = min(100, score)

    severity_counts = classification["severity_counts"]
    if score >= 70 or severity_counts["critical"] > 0:
        rating = "critical"
    elif score >= 40 or severity_counts["high"] > 0:
        rating = "high"
    elif score >= 15 or severity_counts["medium"] > 0:
        rating = "medium"
    elif score > 0:
        rating = "low"
    else:
        rating = "minimal"

    important = []
    for finding in sorted(
        active,
        key=lambda item: SEVERITY_WEIGHTS.get(
            _normalize_severity(item.get("severity")), 0
        ),
        reverse=True,
    )[:5]:
        important.append({
            "check_id": finding.get("checkId"),
            "name": finding.get("name"),
            "category": finding.get("category"),
            "severity": finding.get("severity"),
            "message": finding.get("message"),
            "guidance": finding.get("guidance"),
            "file": finding.get("file"),
        })

    explanation = (
        f"SentinelAI risk score {score}/100 is based only on active, evidenced "
        "HackMyAgent findings using fixed severity weights; it is independent "
        "of the external scanner score."
    )
    return {
        "rating": rating,
        "score": score,
        "explanation": explanation,
        "important_findings": important,
        "methodology": {
            "active_findings_only": True,
            "weights": SEVERITY_WEIGHTS,
            "score_cap": 100,
        },
    }


def calculate_coverage(report: dict[str, Any]) -> dict[str, Any]:
    coverage = report.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    categories = coverage.get("categories")

    examined_categories: list[str] = []
    unexamined_categories: list[str] = []
    if isinstance(categories, list):
        for item in categories:
            if not isinstance(item, dict):
                continue
            category = _safe_text(item.get("category"))
            state = _safe_text(item.get("state")).lower()
            if state == "examined" and category:
                examined_categories.append(category)
            elif state in {"not-examined", "unexamined"} and category:
                unexamined_categories.append(category)

    examined_checks = coverage.get("examinedChecks")
    if examined_checks is None:
        examined_checks = coverage.get("examined") if coverage.get("unit") == "check" else None
    unexamined_checks = coverage.get("unexaminedChecks")
    if unexamined_checks is None:
        unexamined_checks = coverage.get("unexamined") if coverage.get("unit") == "check" else None

    percentage = None
    denominator = None
    if (
        isinstance(examined_checks, int)
        and not isinstance(examined_checks, bool)
        and isinstance(unexamined_checks, int)
        and not isinstance(unexamined_checks, bool)
    ):
        denominator = max(0, examined_checks) + max(0, unexamined_checks)
        if denominator > 0:
            percentage = round(max(0, examined_checks) * 100.0 / denominator, 1)
    elif examined_categories or unexamined_categories:
        denominator = len(examined_categories) + len(unexamined_categories)
        if denominator > 0:
            percentage = round(len(examined_categories) * 100.0 / denominator, 1)

    return {
        "examined_checks": examined_checks if isinstance(examined_checks, int) and not isinstance(examined_checks, bool) else None,
        "unexamined_checks": unexamined_checks if isinstance(unexamined_checks, int) and not isinstance(unexamined_checks, bool) else None,
        "examined_categories": sorted(set(examined_categories)),
        "unexamined_categories": sorted(set(unexamined_categories)),
        "coverage_percentage": percentage,
        "coverage_denominator_reliable": denominator is not None and denominator > 0,
        "methodology": (
            "Percentage is calculated only from explicit check counts with unit='check' "
            "or explicit examined/not-examined category states."
        ),
    }


def calculate_evidence_quality(report: dict[str, Any]) -> dict[str, Any]:
    coverage = report.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}

    unevidenced = coverage.get("unevidencedFailures")
    if isinstance(unevidenced, int) and not isinstance(unevidenced, bool):
        unevidenced_reported = max(0, unevidenced)
    else:
        unevidenced_reported = None

    return {
        "unevidenced_failures_reported": unevidenced_reported,
        "source": "coverage.unevidencedFailures",
        "individual_entries_identified": False,
        "is_independent_metric": True,
    }


def calculate_confidence(
    report: dict[str, Any],
    classification: dict[str, Any],
    coverage: dict[str, Any],
) -> dict[str, Any]:
    score = 100
    evidence: list[str] = []
    missing: list[str] = []
    reasons: list[str] = []

    all_findings = report.get("allFindings")
    findings = report.get("findings")
    if isinstance(all_findings, list):
        evidence.append("HackMyAgent returned an allFindings check list.")
    else:
        missing.append("HackMyAgent allFindings check list.")
        reasons.append("The complete check list is missing.")
        score -= 20
    if isinstance(findings, list):
        evidence.append("HackMyAgent returned a findings list.")
    else:
        missing.append("HackMyAgent findings list.")
        reasons.append("The active finding list is missing.")
        score -= 10

    unknown_count = classification["finding_counts"]["unknown_checks"]
    if unknown_count:
        reasons.append(f"{unknown_count} scanner entries have missing or unknown classification evidence.")
        missing.append("Classification evidence for unknown scanner entries.")
        score -= min(30, unknown_count * 10)

    evidence_quality = calculate_evidence_quality(report)
    unevidenced_count = evidence_quality["unevidenced_failures_reported"]
    if unevidenced_count is None:
        unevidenced_count = 0
    if unevidenced_count:
        reasons.append(f"{unevidenced_count} failures were reported as unevidenced.")
        missing.append("Evidence for unevidenced HackMyAgent failures.")
        missing.append(
            "Individual scanner entries corresponding to the unevidenced failure scalar."
        )
        reasons.append(
            "The unevidenced failure count is a scalar metric; individual entries are not identified."
        )
        score -= min(30, unevidenced_count * 2)

    coverage_raw = report.get("coverage")
    if isinstance(coverage_raw, dict):
        unreadable = coverage_raw.get("unreadableInputs")
        if isinstance(unreadable, dict):
            count = unreadable.get("count")
            if isinstance(count, int) and not isinstance(count, bool) and count > 0:
                reasons.append(f"{count} unreadable inputs reduce evidence completeness.")
                missing.append("Unreadable scanner inputs.")
                score -= min(20, count * 5)
    else:
        reasons.append("HackMyAgent coverage evidence is missing.")
        missing.append("HackMyAgent coverage evidence.")
        score -= 15

    if not coverage["coverage_denominator_reliable"]:
        reasons.append("A reliable coverage percentage could not be derived.")
        missing.append("Reliable examined and unexamined check or category denominators.")
        score -= 10
    else:
        evidence.append("HackMyAgent supplied reliable examined/unexamined coverage states.")

    score = max(0, min(100, score))
    if score >= 80:
        level = "high"
    elif score >= 50:
        level = "medium"
    else:
        level = "low"

    return {
        "level": level,
        "score": score,
        "evidence": evidence,
        "missing_information": missing,
        "reasons_reduced": reasons,
        "methodology": (
            "Starts at 100 and deducts for missing check lists, unknown entries, "
            "unevidenced failures, unreadable inputs, and unreliable coverage. "
            "This is SentinelAI confidence, not HackMyAgent score."
        ),
    }


def summarize_findings(report: dict[str, Any]) -> dict[str, Any]:
    """Build the independent SentinelAI summary and retain external scanner metadata."""
    classification = classify_checks(report)
    risk = calculate_risk(classification)
    coverage = calculate_coverage(report)
    confidence = calculate_confidence(report, classification, coverage)
    evidence_quality = calculate_evidence_quality(report)

    return {
        "finding_counts": classification["finding_counts"],
        "severity_counts": classification["severity_counts"],
        "unknown_severity_count": classification["unknown_severity_count"],
        "risk_assessment": risk,
        "coverage": coverage,
        "evidence_quality": evidence_quality,
        "confidence": confidence,
        "important_recommendations": [
            item.get("guidance")
            or item.get("message")
            or item.get("name")
            for item in risk["important_findings"]
            if isinstance(item, dict)
        ],
        "external_scanner": {
            "name": "HackMyAgent",
            "score": report.get("score"),
            "raw_score": report.get("rawScore"),
            "verdict": report.get("verdict"),
        },
    }


def run_security_scan(target_path: str) -> dict:
    """Execute HackMyAgent safely and return its JSON report."""

    target = validate_target(target_path)

    if not Path(NODE_EXE).is_file():
        raise HackMyAgentError("Node.js executable was not found.")

    if not CLI_JS.is_file():
        raise HackMyAgentError("HackMyAgent CLI was not found.")

    command = [
        str(NODE_EXE),
        str(CLI_JS),
        "secure",
        str(target),
        "--json",
        "--no-registry",
        "--no-contribute",
        "--ci",
        "--static-only",
    ]

    try:
        result = subprocess.run(
            command,
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )

    except subprocess.TimeoutExpired:
        raise HackMyAgentError("Security scan timed out.")

    except OSError:
        raise HackMyAgentError("Could not start HackMyAgent.")

    # Exit code 1 can mean findings were detected.
    # Exit code 2 can mean incomplete measurement.
    # Valid JSON is still useful in either case.
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise HackMyAgentError(
            "HackMyAgent did not return valid JSON. "
            f"Exit code: {result.returncode}"
        )

    if not isinstance(report, dict):
        raise HackMyAgentError("Unexpected scanner report format.")

    summary = summarize_findings(report)

    assessment_id = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )
    timestamp = datetime.now(timezone.utc).isoformat()

    report_path = REPORT_DIR / f"assessment-{assessment_id}.json"

    saved_report = {
        "assessment_id": assessment_id,
        "created_at": timestamp,
        "target": str(target.relative_to(PROJECT_ROOT)),
        "scanner": "HackMyAgent",
        "scanner_exit_code": result.returncode,
        "summary": summary,
        "raw_report": report,
    }

    try:
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        temporary_path = report_path.with_suffix(".json.tmp")
        temporary_path.write_text(
            json.dumps(saved_report, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        temporary_path.replace(report_path)
    except OSError:
        raise HackMyAgentError("Could not save assessment report.")

    return saved_report


def build_compact_response(saved_report: dict[str, Any]) -> dict[str, Any]:
    """Return API-safe response data without the complete scanner evidence."""
    summary = saved_report.get("summary")
    summary = summary if isinstance(summary, dict) else {}

    return {
        "assessment_id": saved_report.get("assessment_id"),
        "status": "completed",
        "target": saved_report.get("target"),
        "timestamp": saved_report.get("created_at"),
        "risk_assessment": summary.get("risk_assessment"),
        "confidence": summary.get("confidence"),
        "finding_counts": summary.get("finding_counts"),
        "severity_counts": summary.get("severity_counts"),
        "coverage": summary.get("coverage"),
        "evidence_quality": summary.get("evidence_quality"),
        "external_hackmyagent": summary.get("external_scanner"),
        "important_recommendations": summary.get("important_recommendations", []),
    }
