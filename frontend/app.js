const state = {
  assessmentId: null,
  assessment: null,
  findings: [],
  filter: "all",
  view: "overview",
  reference: false,
  publicMode: false,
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
    const health = await (await api("/api/health")).json();
    $("#backendStatus").textContent = "Connected";
    $(".status-dot").classList.remove("down");
    state.publicMode = health.mode === "public-demo";
    if (state.publicMode) {
      $("#startButton").disabled = true;
      $("#startButton").textContent = "Live assessment unavailable";
      $("#runStatus").textContent =
        "This public demo is read-only. Start an authorized local assessment in controlled environment.";
    }
  } catch (_) {
    $("#backendStatus").textContent = "Unavailable";
    $(".status-dot").classList.add("down");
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
    state.reference = false;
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
  const pct = Number(coverage.coverage_percentage ?? 0);
  $("#coverageNotice").hidden = !unexamined.length && pct >= 100;
  $("#coverageText").textContent = `${unexamined.length || "Some"} categories were not examined. They are unknown, not secure.`;
  if (unexamined.length) {
    $("#coverageExplanation").textContent =
      `${pct}% coverage means ${coverage.examined_categories?.length || "some"} reported categories were examined and ${unexamined.length} were not examined. Not-examined categories do not have evidence of a pass or failure.`;
  } else {
    $("#coverageExplanation").textContent =
      "All reported categories were examined. This coverage metric does not prove every possible AI-agent attack was tested.";
  }
  $("#coverageMini").style.width = `${pct}%`;
  $("#confidenceBar").style.width = `${Number(confidence.score || 0)}%`;
  $("#riskRing").style.setProperty("--p", Number(risk.score || 0));
  $("#referenceNotice").hidden = !state.reference && !assessment.is_sample;
  if (assessment.is_sample) {
    $("#referenceNotice").innerHTML =
      "<strong>Verified sample assessment</strong><span>This is a clearly labelled published demo result, not a new live scan.</span>";
  }
  $("#downloadButton").title = state.reference ? "Not available for reference data" : "";
  $("#lastInfo").textContent = state.reference ? "Reference data" : `Target ${assessment.target || "unknown"}, ${formatTimestamp(assessment.created_at)}`;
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

  renderDonut(classifications);
  renderFindings();
  if (state.reference) {
    $("#downloadButton").disabled = true;
    ["examinedCategories", "unexaminedCategories"].forEach((id) => { document.getElementById(id).textContent = "Not included in reference data"; });
    $("#recentList").textContent = "History needs the backend.";
  } else loadList("#recentList", 5);
  if (state.view !== "overview") $("#overviewView").hidden = true;
}

function renderDonut(rows) {
  const colors = ["#3fcf8e", "#ef6b73", "#f2b84b", "#5b708c", "#9b8afb"];
  const total = rows.reduce((sum, row) => sum + Number(row[1] || 0), 0) || 1;
  let at = 0;
  const stops = rows.map((row, i) => {
    const from = at;
    at += Number(row[1] || 0) / total * 100;
    return `${colors[i]} ${from}% ${at}%`;
  });
  $("#donut").style.background = `conic-gradient(${stops})`;
  $("#legend").innerHTML = rows.map((row, i) => `<li><i style="background:${colors[i]}"></i>${row[0]} <b>${escapeHtml(row[1] ?? 0)}</b></li>`).join("");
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
    `<tr data-finding-index="${index}" tabindex="0">
      <td>${escapeHtml(finding.check_id || "--")}</td>
      <td>${escapeHtml(finding.name || "--")}<small class="desc">${escapeHtml(finding.description || finding.message || "")}</small></td>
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
    row.addEventListener("keydown", (event) => { if (event.key === "Enter") row.click(); });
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

async function loadList(selector, limit) {
  const list = $(selector);
  list.textContent = "Loading...";
  try {
    const history = await (await api("/api/assessments/history")).json();
    if (!history.length) {
      list.textContent = "No saved assessments. Start one from New assessment.";
      return;
    }
    list.innerHTML = history.slice(0, limit).map((item) => {
      const id = escapeHtml(item.assessment_id);
      const action = state.view === "reports"
        ? `<a class="secondary-button" href="/api/assessments/${encodeURIComponent(item.assessment_id)}/download">Download JSON</a>`
        : `<button class="secondary-button" data-id="${id}">View details</button>`;
      const cell = (value, label) => `<div class="history-stat"><strong>${escapeHtml(value ?? "--")}</strong><span>${label}</span></div>`;
      return `<div class="history-item"><div class="history-id"><strong>${id}</strong><span>${escapeHtml(formatTimestamp(item.created_at))}</span></div>
        ${cell(item.target, "Target")}${cell(item.risk_score, escapeHtml(item.risk_rating || "Risk"))}${cell(item.confidence_score, "Confidence")}${cell("Completed", "Status")}${action}</div>`;
    }).join("");
    list.querySelectorAll("[data-id]").forEach((button) => button.addEventListener("click", () => {
      switchView("overview");
      loadAssessment(button.dataset.id);
    }));
  } catch (error) {
    list.textContent = `Could not load history: ${error.message}`;
  }
}

function switchView(view) {
  state.view = view;
  const titles = { overview: "Assessment overview", new: "New assessment", history: "Assessment history", findings: "Security findings", reports: "Reports", about: "About ARTEMIS" };
  document.querySelectorAll(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === view));
  $("#pageTitle").textContent = titles[view];
  $("#overviewView").hidden = view !== "overview" || !state.assessment;
  $("#findingsView").hidden = view !== "findings";
  $("#newView").hidden = view !== "new";
  $("#aboutView").hidden = view !== "about";
  $("#historyView").hidden = view !== "history" && view !== "reports";
  if (view !== "overview") $("#errorState").hidden = true;
  if (view === "history" || view === "reports") {
    $("#listTitle").textContent = view === "reports" ? "Sanitized reports" : "Assessment history";
    loadList("#historyList");
  }
}

$("#startButton").addEventListener("click", async () => {
  const button = $("#startButton");
  const status = $("#runStatus");
  const started = Date.now();
  button.disabled = true;
  const timer = setInterval(() => { status.innerHTML = `<div class="spinner"></div>Scanning, ${Math.round((Date.now() - started) / 1000)}s elapsed`; }, 500);
  try {
    const response = await api("/api/assessments", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ target_path: $("#target").value }) });
    const result = await response.json();
    clearInterval(timer);
    status.innerHTML = `<p>Assessment completed. Risk ${escapeHtml(result.risk_assessment?.score ?? "--")}/100, confidence ${escapeHtml(result.confidence?.score ?? "--")}/100, coverage ${escapeHtml(result.coverage?.coverage_percentage ?? "--")}%.</p><button class="secondary-button" id="openResult">View results</button>`;
    $("#openResult").addEventListener("click", () => switchView("overview"));
    await loadAssessment(result.assessment_id);
  } catch (error) {
    clearInterval(timer);
    status.textContent = `Assessment failed: ${error.message}`;
  } finally {
    button.disabled = false;
  }
});

$("#referenceButton").addEventListener("click", () => {
  state.reference = true;
  state.assessmentId = null;
  state.findings = [];
  state.assessment = {
    assessment_id: "(reference)",
    finding_counts: { total_checks: 37, passed_checks: 28, active_findings: 0, suppressed_findings: 1, not_applicable_checks: 8, unknown_checks: 0 },
    risk_assessment: { score: 0, rating: "Minimal" },
    confidence: { score: 70, level: "Medium" },
    coverage: { coverage_percentage: 68 },
    evidence_quality: { unevidenced_failures_reported: 36 },
    external_scanner: { name: "HackMyAgent", score: 100, verdict: "Pass" },
  };
  renderAssessment();
});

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
  loadHealth();
  if (state.view === "history" || state.view === "reports") loadList("#historyList");
  else if (state.assessmentId) loadAssessment(state.assessmentId);
  else loadLatestAssessment();
});

$("#downloadButton").addEventListener("click", () => {
  if (state.assessmentId) {
    window.location.href = `/api/assessments/${encodeURIComponent(state.assessmentId)}/download`;
  }
});

loadHealth();
loadLatestAssessment();
