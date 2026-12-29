const state = {
  assessmentId: null,
  assessment: null,
  findings: [],
  filter: "all",
};

const $ = (selector) => document.querySelector(selector);

async function api(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      message = body.detail || message;
    } catch (_) {}
    throw new Error(message);
  }
  return response;
}

function escapeHtml(value) {
  const div = document.createElement("div");
  div.textContent = value == null ? "" : String(value);
  return div.innerHTML;
}

function formatTimestamp(value) {
  if (!value) return "Unavailable";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function ratingClass(value) {
  return String(value || "").toLowerCase().replace(/[^a-z]/g, "");
}

async function loadHealth() {
  try {
    await api("/api/health");
    $("#backendStatus").textContent = "Operational";
  } catch (_) {
    $("#backendStatus").textContent = "Unavailable";
  }
}

async function loadLatestAssessment() {
  $("#loadingState").hidden = false;
  $("#errorState").hidden = true;
  $("#overviewView").hidden = true;

  try {
    const historyResponse = await api("/api/assessments/history");
    const history = await historyResponse.json();
    if (!history.length) {
      throw new Error("No saved assessments are available.");
    }
    await loadAssessment(history[0].assessment_id);
  } catch (error) {
    $("#loadingState").hidden = true;
    $("#errorState").hidden = false;
    $("#errorMessage").textContent = error.message;
  }
}

async function loadAssessment(id) {
  $("#loadingState").hidden = false;
  $("#errorState").hidden = true;
  $("#overviewView").hidden = true;

  try {
    const response = await api(`/api/assessments/${encodeURIComponent(id)}`);
    const data = await response.json();
    state.assessmentId = id;
    state.assessment = data.assessment;
    state.findings = data.findings || [];
    renderAssessment();
  } catch (error) {
    $("#loadingState").hidden = true;
    $("#errorState").hidden = false;
    $("#errorMessage").textContent = error.message;
  }
}

function renderAssessment() {
  const assessment = state.assessment;
  const risk = assessment.risk_assessment || {};
  const confidence = assessment.confidence || {};
  const coverage = assessment.coverage || {};
  const findingCounts = assessment.finding_counts || {};
  const evidence = assessment.evidence_quality || {};
  const scanner = assessment.external_scanner || {};

  $("#loadingState").hidden = true;
  $("#errorState").hidden = true;
  $("#overviewView").hidden = false;
  $("#downloadButton").disabled = false;
  $("#pageTitle").textContent = `Assessment ${assessment.assessment_id || state.assessmentId}`;

  $("#riskScore").textContent = risk.score ?? "--";
  $("#riskRating").textContent = risk.rating || "Unknown";
  $("#riskRating").className = `rating-badge ${ratingClass(risk.rating)}`;
  $("#confidenceScore").textContent = confidence.score ?? "--";
  $("#confidenceLevel").textContent = confidence.level || "Unknown";
  $("#coverageScore").textContent = coverage.coverage_percentage ?? "--";
  $("#totalChecks").textContent = findingCounts.total_checks ?? "--";

  const unexamined = coverage.unexamined_categories || [];
  $("#coverageNotice").hidden = unexamined.length === 0;
  $("#coverageBar").style.width = `${Number(coverage.coverage_percentage || 0)}%`;

  const classifications = [
    ["Passed", findingCounts.passed_checks, "passed"],
    ["Active", findingCounts.active_findings, "active"],
    ["Suppressed", findingCounts.suppressed_findings, "suppressed"],
    ["Not applicable", findingCounts.not_applicable_checks, "not_applicable"],
    ["Unknown", findingCounts.unknown_checks, "unknown"],
  ];
  $("#classificationGrid").innerHTML = classifications.map(([label, value, status]) =>
    `<div class="classification-item"><strong>${escapeHtml(value ?? 0)}</strong><span>${escapeHtml(label)}</span></div>`
  ).join("");

  $("#unevidencedCount").textContent = evidence.unevidenced_failures_reported ?? "--";
  $("#evidenceMessage").textContent = evidence.individual_entries_identified
    ? "Individual unevidenced entries are identified."
    : "Individual entries are not identified by the scanner.";

  renderCategories("examinedCategories", coverage.examined_categories || []);
  renderCategories("unexaminedCategories", unexamined);

  $("#scannerName").textContent = scanner.name || assessment.scanner || "HackMyAgent";
  $("#scannerScore").textContent = scanner.score ?? scanner.raw_score ?? "--";
  $("#scannerVerdict").textContent = scanner.verdict || "--";
  $("#scanTimestamp").textContent = formatTimestamp(assessment.created_at);

  renderFindings();
}

function renderCategories(id, categories) {
  const element = document.getElementById(id);
  if (!categories.length) {
    element.innerHTML = `<span class="category-chip">None reported</span>`;
    return;
  }
  element.innerHTML = categories.map((category) =>
    `<span class="category-chip">${escapeHtml(category)}</span>`
  ).join("");
}

function renderFindings() {
  const findings = state.findings.filter((finding) =>
    state.filter === "all" || finding.status === state.filter
  );
  const table = $("#findingsTable");
  if (!findings.length) {
    table.innerHTML = `<tr><td colspan="5">No findings match this filter.</td></tr>`;
    return;
  }
  table.innerHTML = findings.map((finding, index) =>
    `<tr data-finding-index="${index}">
      <td>${escapeHtml(finding.check_id || "--")}</td>
      <td>${escapeHtml(finding.name || "--")}</td>
      <td><span class="severity-badge ${ratingClass(finding.severity)}">${escapeHtml(finding.severity || "unknown")}</span></td>
      <td>${escapeHtml(finding.category || "--")}</td>
      <td><span class="status-badge ${escapeHtml(finding.status)}">${escapeHtml(finding.status?.replace("_", " ") || "unknown")}</span></td>
    </tr>`
  ).join("");

  [...table.querySelectorAll("tr[data-finding-index]")].forEach((row) => {
    row.addEventListener("click", () => {
      const visibleIndex = Number(row.dataset.findingIndex);
      openFinding(findings[visibleIndex]);
    });
  });
}

function openFinding(finding) {
  $("#modalCheckId").textContent = finding.check_id || "Unknown check";
  $("#modalName").textContent = finding.name || "Unnamed check";
  $("#modalDescription").textContent = finding.description || finding.message || "No description provided.";
  $("#modalGuidance").textContent = finding.guidance || "No guidance provided.";
  $("#modalBadges").innerHTML =
    `<span class="severity-badge ${ratingClass(finding.severity)}">${escapeHtml(finding.severity || "unknown")}</span>` +
    `<span class="status-badge ${escapeHtml(finding.status)}">${escapeHtml(finding.status?.replace("_", " ") || "unknown")}</span>`;
  $("#findingModal").hidden = false;
}

async function loadHistory() {
  $("#loadingState").hidden = false;
  $("#errorState").hidden = true;
  $("#historyView").hidden = true;
  try {
    const response = await api("/api/assessments/history");
    const history = await response.json();
    $("#loadingState").hidden = true;
    $("#historyView").hidden = false;
    const list = $("#historyList");
    if (!history.length) {
      list.innerHTML = `<div class="state-card"><p>No saved assessments.</p></div>`;
      return;
    }
    list.innerHTML = history.map((item) =>
      `<div class="history-item" data-assessment-id="${escapeHtml(item.assessment_id)}">
        <div class="history-id"><strong>${escapeHtml(item.assessment_id)}</strong><span>${escapeHtml(formatTimestamp(item.created_at))}</span></div>
        <div class="history-stat"><strong>${escapeHtml(item.risk_rating || "Unknown")}</strong><span>Risk ${escapeHtml(item.risk_score ?? "--")}/100</span></div>
        <div class="history-stat"><strong>${escapeHtml(item.confidence_score ?? "--")}/100</strong><span>Confidence</span></div>
        <div class="history-stat"><strong>${escapeHtml(item.coverage_percentage ?? "--")}%</strong><span>Coverage</span></div>
        <div class="history-stat"><strong>${escapeHtml(item.total_checks ?? "--")}</strong><span>Checks</span></div>
        <button class="secondary-button" data-view-assessment>View</button>
      </div>`
    ).join("");
    [...list.querySelectorAll("[data-assessment-id]")].forEach((item) => {
      item.addEventListener("click", async () => {
        switchView("overview");
        await loadAssessment(item.dataset.assessmentId);
      });
    });
  } catch (error) {
    $("#loadingState").hidden = true;
    $("#errorState").hidden = false;
    $("#errorMessage").textContent = error.message;
  }
}

function switchView(view) {
  document.querySelectorAll(".nav-item").forEach((item) =>
    item.classList.toggle("active", item.dataset.view === view)
  );
  $("#pageTitle").textContent = view === "history" ? "Assessment history" : "Assessment overview";
  $("#overviewView").hidden = view !== "overview";
  $("#historyView").hidden = view !== "history";
  if (view === "history") loadHistory();
}

document.querySelectorAll(".nav-item").forEach((item) => {
  item.addEventListener("click", () => switchView(item.dataset.view));
});

document.querySelectorAll("[data-close-modal]").forEach((item) =>
  item.addEventListener("click", () => { $("#findingModal").hidden = true; })
);

document.querySelectorAll(".filter").forEach((button) => {
  button.addEventListener("click", () => {
    state.filter = button.dataset.status;
    document.querySelectorAll(".filter").forEach((item) => item.classList.toggle("active", item === button));
    renderFindings();
  });
});

$("#refreshButton").addEventListener("click", () => {
  if (state.assessmentId) loadAssessment(state.assessmentId);
  else loadLatestAssessment();
});

$("#downloadButton").addEventListener("click", () => {
  if (state.assessmentId) {
    window.location.href = `/api/assessments/${encodeURIComponent(state.assessmentId)}/download`;
  }
});

loadHealth();
loadLatestAssessment();
