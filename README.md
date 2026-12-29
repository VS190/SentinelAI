# ARTEMIS

## AI Agent Security Assessment Framework

**Securing the Next Generation of Autonomous AI Agents.**

ARTEMIS is a local security assessment dashboard for AI agents. It presents HackMyAgent results as clear classifications, evidence quality, category coverage, and assessment history through a FastAPI backend and a professional HTML/CSS/JavaScript interface.

Repository: https://github.com/VS190/SentinelAI

> ARTEMIS does not invent a new expansion for its name. It is the official identity of this project.

## Problem Statement

AI-agent security reports can contain large volumes of technical evidence, while presentation-ready summaries need consistent terminology and clear separation between scanner output, coverage limitations, risk, and confidence.

## Proposed Solution

ARTEMIS provides a concise assessment layer that:

- Keeps finding classification separate from evidence counts
- Reports scanner and ARTEMIS metrics independently
- Preserves assessment history
- Displays individual finding details
- Exports sanitized JSON reports
- Restricts live scanning to an approved demo target

## Features

- FastAPI assessment API
- HackMyAgent integration
- Finding classification
- Risk and confidence assessment
- Category coverage reporting
- Evidence quality reporting
- Assessment history
- Individual assessment details
- Sanitized report downloads
- Responsive cybersecurity dashboard

## System Architecture

```mermaid
flowchart LR
    U[User or Presenter] --> D[ARTEMIS Dashboard]
    D -->|HTTP| F[FastAPI]
    F --> A[Assessment API]
    A --> E[Assessment Engine]
    E --> C[Classification]
    E --> R[Risk]
    E --> CO[Confidence]
    E --> CV[Coverage]
    E --> EQ[Evidence Quality]
    F --> H[HackMyAgent Integration]
    H --> T[Approved target-demo]
    H --> P[Local Assessment Reports]
    P --> A
    A -->|Sanitized data| D
```

See [ARCHITECTURE.md](presentation/ARCHITECTURE.md) for the complete architecture.

## Technology Stack

- Backend: Python, FastAPI
- Frontend: HTML, CSS, JavaScript
- Scanner integration: HackMyAgent
- Testing: pytest
- Local report storage: JSON

## Installation

Requirements:

- Windows
- Python 3.12 or compatible
- Node.js
- HackMyAgent installed for live assessments

Open a terminal in the project root:

```powershell
cd C:\Users\sujay\SentinelAI\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## How to Run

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

## Verified Assessment Results

The following results are verified for the assessed demo target only:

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
| ARTEMIS risk | 0/100 — Minimal |
| ARTEMIS confidence | 70/100 — Medium |
| HackMyAgent external score | 100 |
| External verdict | Pass |

The separate unevidenced-failure count does not identify 36 individual findings. These results do not guarantee complete security or detection of every AI-agent attack.

## Screenshots

Dashboard screenshots can be added here after capture. Screenshot files should not contain credentials or raw scanner reports.

## API Overview

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Check backend health |
| GET | `/api/assessments/history` | List saved assessments |
| GET | `/api/assessments/{id}` | Get assessment summary and finding details |
| GET | `/api/assessments/{id}/download` | Download the sanitized JSON report |
| POST | `/api/assessments` | Run a scan against the approved demo target |

## Security Limitations

- Live assessments are restricted to `target-demo/` and subdirectories.
- Assessment exports omit raw scanner reports.
- `reports/`, `.env` files, credentials, virtual environments, caches, and backups are excluded by `.gitignore`.
- A Pass verdict or low risk score does not establish complete security.
- Coverage and evidence quality must be interpreted separately.

## Presentation

- [Presentation Guide](presentation/PRESENTATION_GUIDE.md)
- [Project Demo Script](presentation/PROJECT_DEMO_SCRIPT.md)
- [Architecture](presentation/ARCHITECTURE.md)
- PowerPoint: generate `presentation/ARTEMIS_Presentation.pptx` separately

## Tests

```powershell
cd C:\Users\sujay\SentinelAI\backend
.\.venv\Scripts\python.exe -m pytest -q
```

## Public Deployment

The public deployment is deliberately read-only. Visitors can view the verified sample assessment and sanitized reports, but live scanner execution is disabled.

Recommended platform: Render Web Service using Docker.

1. Push this repository to GitHub.
2. In Render, select **New > Web Service** and connect `VS190/SentinelAI`.
3. Choose Docker as the runtime.
4. Use `/api/health` as the health-check path.
5. Add these environment variables:

| Variable | Value |
|---|---|
| `ARTEMIS_PUBLIC_DEMO_MODE` | `true` |
| `ARTEMIS_ENABLE_LIVE_ASSESSMENTS` | `false` |
| `ARTEMIS_LOG_LEVEL` | `INFO` |

The container start command is generated from `Dockerfile`. HTTPS is provided by the hosting platform.

The public demo does not require database storage because it serves a packaged sanitized assessment. Local live assessments continue to use the existing JSON report directory and remain disabled when the public variables are set.

For a controlled live deployment, authentication and persistent storage must be added before enabling `ARTEMIS_ENABLE_LIVE_ASSESSMENTS=true`.
