# SentinelAI

SentinelAI is a local AI-agent security assessment dashboard built with FastAPI, HTML, CSS, JavaScript, and HackMyAgent.

It converts scanner output into a concise assessment view, preserves assessment history, and separates scanner evidence from SentinelAI risk and confidence calculations.

## Features

- FastAPI assessment API
- HackMyAgent security scan integration
- Finding classification: passed, active, suppressed, not applicable, unknown
- Risk and confidence assessment
- Category coverage reporting
- Independent unevidenced-failure reporting
- Assessment history and detail views
- Sanitized JSON report downloads
- HTML/CSS/JavaScript dashboard

## Verified Assessment Results

The following values were verified from the completed project assessment:

| Metric | Result |
|---|---:|
| Total checks | 37 |
| Passed | 28 |
| Active | 0 |
| Suppressed | 1 |
| Not applicable | 8 |
| Unknown | 0 |
| Unevidenced failures reported separately | 36 |
| Coverage | 68% |
| SentinelAI risk | 0/100 - Minimal |
| SentinelAI confidence | 70/100 - Medium |
| HackMyAgent external score | 100 |
| External verdict | Pass |

These are assessment results for the demo target, not a guarantee that every AI-agent deployment is secure.

## Project Structure

```text
backend/
  app/
    api/          FastAPI assessment endpoints
    services/     HackMyAgent integration and assessment calculations
  tests/          Backend pytest tests
frontend/         Dashboard HTML, CSS, and JavaScript
reports/          Local assessment reports (excluded from Git)
target-demo/      The approved local demo scan target
presentation/     Presentation guide, demo script, and architecture
```

## Requirements

- Windows
- Python 3.12 or compatible
- Node.js
- HackMyAgent installed for live scans

## Run the Project

Open a terminal in the project root.

```powershell
cd C:\Users\sujay\SentinelAI\backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload
```

Open:

- Dashboard: http://127.0.0.1:8000
- API documentation: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/api/health

Stop the server with `Ctrl+C`.

## Run Tests

```powershell
cd C:\Users\sujay\SentinelAI\backend
.\.venv\Scripts\python.exe -m pytest -q
```

## Safety and Publishing

- Live scans are restricted to `target-demo/` and its subdirectories.
- Assessment exports are limited to compact summaries and finding details.
- Raw scanner reports are stored locally and excluded from Git.
- `.env` files, credentials, virtual environments, caches, backups, and reports are excluded by `.gitignore`.
- Do not publish real target content or credentials.

## Presentation

Use these files for the project presentation:

- [Presentation Guide](presentation/PRESENTATION_GUIDE.md)
- [Project Demo Script](presentation/PROJECT_DEMO_SCRIPT.md)
- [Architecture](presentation/ARCHITECTURE.md)
- [PowerPoint Presentation](presentation/SentinelAI_Presentation.pptx) - generate this separately in PowerPoint or from your own presentation tool

## API Overview

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Check backend health |
| GET | `/api/assessments/history` | List saved assessments |
| GET | `/api/assessments/{id}` | Get assessment summary and finding details |
| GET | `/api/assessments/{id}/download` | Download the sanitized JSON report |
| POST | `/api/assessments` | Run a scan against the approved demo target |
