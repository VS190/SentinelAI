import json
import os
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import hackmyagent


def completed(stdout: str, returncode: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=["mock-hackmyagent"],
        returncode=returncode,
        stdout=stdout,
        stderr="",
    )


def test_valid_report_classification_and_multiple_severities():
    report = {
        "allFindings": [
            {"checkId": "A", "name": "Critical", "category": "x", "severity": "critical", "passed": False},
            {"checkId": "B", "name": "High", "category": "x", "severity": "high", "passed": False},
            {"checkId": "C", "name": "Medium", "category": "x", "severity": "medium", "passed": False},
            {"checkId": "D", "name": "Low", "category": "x", "severity": "low", "passed": False},
            {"checkId": "E", "name": "Info", "category": "x", "severity": "info", "passed": False},
            {"checkId": "F", "name": "Pass", "category": "x", "severity": "high", "passed": True},
        ],
        "findings": [
            {"checkId": "A", "passed": False, "severity": "critical"},
        ],
    }
    result = hackmyagent.summarize_findings(report)
    assert result["finding_counts"]["total_checks"] == 6
    assert result["finding_counts"]["active_findings"] == 5
    assert result["finding_counts"]["passed_checks"] == 1
    assert result["severity_counts"] == {
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 1,
        "informational": 1,
    }
    assert result["risk_assessment"]["score"] == 83


def test_passed_failed_not_applicable_suppressed_and_unknown():
    report = {
        "allFindings": [
            {"checkId": "PASS", "passed": True, "severity": "high"},
            {"checkId": "FAIL", "passed": False, "severity": "low"},
            {"checkId": "NA", "notApplicable": {"reason": "missing file"}, "message": "not applicable"},
            {"checkId": "SUP", "passed": False, "severity": "medium"},
            {"checkId": "UNKNOWN", "name": "No result state"},
            "malformed",
        ],
        "coverage": {
            "suppressedFailures": [
                {"checkId": "SUP", "name": "Suppressed", "category": "x", "severity": "medium"}
            ],
            "unevidencedFailures": 2,
        },
    }
    result = hackmyagent.summarize_findings(report)
    counts = result["finding_counts"]
    assert counts["passed_checks"] == 1
    assert counts["active_findings"] == 1
    assert counts["suppressed_findings"] == 1
    assert counts["not_applicable_checks"] == 1
    assert counts["unknown_checks"] == 2
    evidence = result["evidence_quality"]
    assert evidence == {
        "unevidenced_failures_reported": 2,
        "source": "coverage.unevidencedFailures",
        "individual_entries_identified": False,
        "is_independent_metric": True,
    }
    assert "unevidenced_checks" not in counts


def test_missing_passed_never_becomes_failed():
    classification = hackmyagent.classify_checks({
        "allFindings": [{"checkId": "X", "severity": "high", "message": "No result"}]
    })
    assert classification["finding_counts"]["active_findings"] == 0
    assert classification["finding_counts"]["unknown_checks"] == 1


def test_unknown_severity_and_empty_findings():
    unknown = hackmyagent.classify_checks({
        "allFindings": [{"checkId": "X", "passed": False, "severity": "unexpected"}]
    })
    assert unknown["unknown_severity_count"] == 1
    assert unknown["severity_counts"]["critical"] == 0

    empty = hackmyagent.summarize_findings({"allFindings": [], "findings": []})
    assert empty["finding_counts"]["total_checks"] == 0
    assert empty["risk_assessment"]["rating"] == "minimal"
    assert empty["risk_assessment"]["score"] == 0


def test_coverage_category_percentage_and_check_percentage():
    report = {
        "allFindings": [],
        "coverage": {
            "categories": [
                {"category": "auth", "state": "examined"},
                {"category": "api", "state": "examined"},
                {"category": "network", "state": "not-examined"},
            ]
        },
    }
    coverage = hackmyagent.calculate_coverage(report)
    assert coverage["coverage_percentage"] == 66.7
    assert coverage["examined_categories"] == ["api", "auth"]
    assert coverage["unexamined_categories"] == ["network"]

    explicit = hackmyagent.calculate_coverage({
        "coverage": {"unit": "check", "examined": 8, "unexamined": 2}
    })
    assert explicit["coverage_percentage"] == 80.0


def test_confidence_reduces_for_missing_and_unknown_evidence():
    report = {
        "allFindings": [{"checkId": "X", "passed": False, "severity": "high"}],
        "findings": [{"checkId": "X", "passed": False, "severity": "high"}],
        "coverage": {
            "unevidencedFailures": 3,
            "unreadableInputs": {"count": 2, "codes": {}, "directories": 0},
        },
    }
    classification = hackmyagent.classify_checks(report)
    coverage = hackmyagent.calculate_coverage(report)
    confidence = hackmyagent.calculate_confidence(report, classification, coverage)
    assert confidence["score"] == 74
    assert "unevidenced" in " ".join(confidence["reasons_reduced"]).lower()
    assert confidence["level"] == "medium"


def test_malformed_json(monkeypatch, tmp_path):
    target = tmp_path / "target-demo"
    target.mkdir()
    node = tmp_path / "node.exe"
    node.write_text("mock")
    cli = tmp_path / "cli.js"
    cli.write_text("mock")
    monkeypatch.setattr(hackmyagent, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(hackmyagent, "ALLOWED_TARGET", target)
    monkeypatch.setattr(hackmyagent, "NODE_EXE", str(node))
    monkeypatch.setattr(hackmyagent, "CLI_JS", cli)
    monkeypatch.setattr(hackmyagent.subprocess, "run", lambda *a, **k: completed("{not-json"))

    with pytest.raises(hackmyagent.HackMyAgentError, match="valid JSON"):
        hackmyagent.run_security_scan("target-demo")


def test_path_traversal_rejection(monkeypatch, tmp_path):
    allowed = tmp_path / "target-demo"
    allowed.mkdir()
    outside = tmp_path.parent / "outside"
    outside.mkdir(exist_ok=True)
    monkeypatch.setattr(hackmyagent, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(hackmyagent, "ALLOWED_TARGET", allowed)

    with pytest.raises(hackmyagent.HackMyAgentError, match="prohibited"):
        hackmyagent.validate_target("../outside")


def test_symlink_escape_rejection(monkeypatch, tmp_path):
    allowed = tmp_path / "target-demo"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    link = tmp_path / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable")

    monkeypatch.setattr(hackmyagent, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(hackmyagent, "ALLOWED_TARGET", allowed)
    with pytest.raises(hackmyagent.HackMyAgentError, match="prohibited"):
        hackmyagent.validate_target("escape")


def test_report_storage_and_saved_raw_report(monkeypatch, tmp_path):
    target = tmp_path / "target-demo"
    target.mkdir()
    node = tmp_path / "node.exe"
    node.write_text("mock")
    cli = tmp_path / "cli.js"
    cli.write_text("mock")
    report_dir = tmp_path / "reports"
    monkeypatch.setattr(hackmyagent, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(hackmyagent, "ALLOWED_TARGET", target)
    monkeypatch.setattr(hackmyagent, "NODE_EXE", str(node))
    monkeypatch.setattr(hackmyagent, "CLI_JS", cli)
    monkeypatch.setattr(hackmyagent, "REPORT_DIR", report_dir)
    raw = {
        "findings": [{"checkId": "X", "passed": False, "severity": "medium"}],
        "allFindings": [{"checkId": "X", "passed": False, "severity": "medium"}],
        "verdict": "warn",
        "score": 91,
        "rawScore": 91,
    }
    monkeypatch.setattr(hackmyagent.subprocess, "run", lambda *a, **k: completed(json.dumps(raw)))

    saved = hackmyagent.run_security_scan("target-demo")
    path = report_dir / f"assessment-{saved['assessment_id']}.json"
    assert path.is_file()
    persisted = json.loads(path.read_text(encoding="utf-8"))
    assert persisted["raw_report"] == raw
    assert persisted["scanner"] == "HackMyAgent"
    assert persisted["summary"]["external_scanner"]["score"] == 91


def test_report_storage_failure(monkeypatch, tmp_path):
    target = tmp_path / "target-demo"
    target.mkdir()
    node = tmp_path / "node.exe"
    node.write_text("mock")
    cli = tmp_path / "cli.js"
    cli.write_text("mock")
    blocked_report_dir = tmp_path / "not-a-directory"
    blocked_report_dir.write_text("blocked")
    monkeypatch.setattr(hackmyagent, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(hackmyagent, "ALLOWED_TARGET", target)
    monkeypatch.setattr(hackmyagent, "NODE_EXE", str(node))
    monkeypatch.setattr(hackmyagent, "CLI_JS", cli)
    monkeypatch.setattr(hackmyagent, "REPORT_DIR", blocked_report_dir)
    monkeypatch.setattr(hackmyagent.subprocess, "run", lambda *a, **k: completed(json.dumps({"allFindings": []})))

    with pytest.raises(hackmyagent.HackMyAgentError, match="save assessment report"):
        hackmyagent.run_security_scan("target-demo")


def test_compact_api_response(monkeypatch):
    monkeypatch.setattr("app.api.assessments.LIVE_ASSESSMENTS_ENABLED", True)
    saved = {
        "assessment_id": "20260101",
        "created_at": "2026-01-01T00:00:00+00:00",
        "target": "target-demo",
        "summary": {
            "risk_assessment": {"rating": "low", "score": 5},
            "confidence": {"level": "high", "score": 90},
            "finding_counts": {"total_checks": 1},
            "severity_counts": {"low": 1},
            "coverage": {"coverage_percentage": 50.0},
            "evidence_quality": {
                "unevidenced_failures_reported": 36,
                "source": "coverage.unevidencedFailures",
                "individual_entries_identified": False,
                "is_independent_metric": True,
            },
            "external_scanner": {"name": "HackMyAgent", "score": 95, "verdict": "pass"},
            "important_recommendations": ["Fix the issue"],
        },
        "raw_report": {"secret": "must-not-be-returned"},
    }
    monkeypatch.setattr("app.api.assessments.run_security_scan", lambda _: saved)
    client = TestClient(app)
    response = client.post("/api/assessments", json={"target_path": "target-demo"})
    assert response.status_code == 200
    body = response.json()
    assert body["assessment_id"] == "20260101"
    assert body["status"] == "completed"
    assert "raw_report" not in body
    assert "secret" not in response.text
    assert body["evidence_quality"]["individual_entries_identified"] is False
    assert "unevidenced_checks" not in body["finding_counts"]


def test_existing_saved_report_evidence_quality(monkeypatch):
    monkeypatch.setattr("app.api.assessments.LIVE_ASSESSMENTS_ENABLED", True)
    report_path = Path(__file__).resolve().parents[2] / "reports" / "assessment-20261229T091439429298Z.json"
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    saved["summary"] = hackmyagent.summarize_findings(saved["raw_report"])
    counts = saved["summary"]["finding_counts"]
    primary_names = (
        "passed_checks",
        "active_findings",
        "suppressed_findings",
        "not_applicable_checks",
        "unknown_checks",
    )

    assert sum(counts[name] for name in primary_names) == counts["total_checks"]

    monkeypatch.setattr("app.api.assessments.run_security_scan", lambda _: saved)
    client = TestClient(app)
    response = client.post("/api/assessments", json={"target_path": "target-demo"})
    body = response.json()

    assert response.status_code == 200
    assert body["finding_counts"] == counts
    assert "unevidenced_checks" not in body["finding_counts"]
    assert body["evidence_quality"]["unevidenced_failures_reported"] == 36
    assert body["evidence_quality"]["source"] == "coverage.unevidencedFailures"
    assert body["evidence_quality"]["individual_entries_identified"] is False
    assert body["evidence_quality"]["is_independent_metric"] is True
    assert "raw_report" not in body


def test_assessment_history_empty(monkeypatch, tmp_path):
    empty_reports = tmp_path / "reports"
    empty_reports.mkdir()
    monkeypatch.setattr("app.api.assessments.REPORT_DIR", empty_reports)
    client = TestClient(app)
    response = client.get("/api/assessments/history")
    assert response.status_code == 200
    assert response.json() == []


def test_assessment_history_and_existing_detail(monkeypatch, tmp_path):
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    raw = {
        "allFindings": [
            {"checkId": "PASS-1", "name": "Safe check", "description": "No issue",
             "category": "test", "severity": "low", "passed": True,
             "message": "Passed", "guidance": "Keep it."},
        ],
        "findings": [],
        "coverage": {
            "unevidencedFailures": 0,
            "suppressedFailures": [],
            "categories": [
                {"category": "test", "state": "examined"},
            ],
        },
        "score": 100,
        "rawScore": 100,
        "verdict": "pass",
    }
    assessment_id = "20260101T000000000000Z"
    saved = {
        "assessment_id": assessment_id,
        "created_at": "2026-01-01T00:00:00+00:00",
        "target": "target-demo",
        "scanner": "HackMyAgent",
        "scanner_exit_code": 0,
        "summary": hackmyagent.summarize_findings(raw),
        "raw_report": raw,
    }
    (report_dir / f"assessment-{assessment_id}.json").write_text(
        json.dumps(saved),
        encoding="utf-8",
    )
    monkeypatch.setattr("app.api.assessments.REPORT_DIR", report_dir)

    client = TestClient(app)
    history = client.get("/api/assessments/history")
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["assessment_id"] == assessment_id

    detail = client.get(f"/api/assessments/{assessment_id}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["assessment"]["finding_counts"]["total_checks"] == 1
    assert body["findings"][0]["check_id"] == "PASS-1"
    assert "raw_report" not in body


def test_public_demo_history_and_live_scan_disabled(monkeypatch):
    monkeypatch.setattr("app.api.assessments.PUBLIC_DEMO_MODE", True)
    monkeypatch.setattr("app.api.assessments.LIVE_ASSESSMENTS_ENABLED", False)
    client = TestClient(app)

    history = client.get("/api/assessments/history")
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["is_sample"] is True
    assert history.json()[0]["total_checks"] == 37

    response = client.post(
        "/api/assessments",
        json={"target_path": "target-demo"},
    )
    assert response.status_code == 503


def test_missing_and_invalid_assessment_ids(monkeypatch, tmp_path):
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    monkeypatch.setattr("app.api.assessments.REPORT_DIR", report_dir)
    client = TestClient(app)

    invalid = client.get("/api/assessments/not-an-id")
    assert invalid.status_code == 400

    missing = client.get("/api/assessments/20260101T000000000000Z")
    assert missing.status_code == 404


def test_assessment_download_is_sanitized(monkeypatch, tmp_path):
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    assessment_id = "20260101T000000000000Z"
    raw = {
        "allFindings": [{
            "checkId": "SEC-1",
            "name": "Secret check",
            "description": "Secret description",
            "category": "secrets",
            "severity": "high",
            "passed": False,
            "message": "Potential issue",
            "guidance": "Rotate credentials",
        }],
        "findings": [],
        "coverage": {"unevidencedFailures": 0, "suppressedFailures": []},
        "score": 80,
        "rawScore": 80,
        "verdict": "warn",
    }
    saved = {
        "assessment_id": assessment_id,
        "created_at": "2026-01-01T00:00:00+00:00",
        "target": "target-demo",
        "scanner": "HackMyAgent",
        "scanner_exit_code": 1,
        "summary": hackmyagent.summarize_findings(raw),
        "raw_report": raw,
    }
    (report_dir / f"assessment-{assessment_id}.json").write_text(
        json.dumps(saved),
        encoding="utf-8",
    )
    monkeypatch.setattr("app.api.assessments.REPORT_DIR", report_dir)
    client = TestClient(app)

    response = client.get(f"/api/assessments/{assessment_id}/download")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert "attachment" in response.headers["content-disposition"]
    downloaded = response.json()
    assert "raw_report" not in downloaded
    assert downloaded["findings"][0]["check_id"] == "SEC-1"
