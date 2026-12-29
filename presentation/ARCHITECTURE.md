# ARTEMIS Architecture

**AI Agent Security Assessment Framework**

## Architecture Diagram

```mermaid
flowchart LR
    U[Presenter or User] --> B[Browser Dashboard]
    B -->|HTTP requests| F[FastAPI Backend]

    F --> R[Assessment API]
    R --> E[Assessment Engine]
    R --> D[Dashboard JSON]

    E --> C[Finding Classification]
    E --> X[Risk Calculation]
    E --> V[Confidence Calculation]
    E --> O[Category Coverage]
    E --> Q[Evidence Quality]

    F --> H[HackMyAgent Integration]
    H --> T[Approved target-demo directory]
    H --> S[HackMyAgent CLI]
    S --> H

    H --> P[Local Assessment Reports]
    P --> R
    R -->|Sanitized summary and findings| B
    R -->|Sanitized JSON download| U
```

## Components

### Browser Dashboard

The dashboard is implemented with static HTML, CSS, and JavaScript. It loads assessment history, displays the latest assessment, filters finding details, and downloads sanitized JSON.

### FastAPI Backend

FastAPI serves the dashboard and assessment API. It provides health, history, detail, download, and assessment-run endpoints.

### HackMyAgent Integration

The integration validates target paths, runs the local HackMyAgent CLI against `target-demo`, and stores the assessment result locally.

### Assessment Engine

The engine classifies scanner entries, calculates risk and confidence, determines category coverage, and reports evidence quality. Existing formulas are not changed for presentation preparation.

### Local Report Storage

Reports are stored locally for history. Raw reports remain excluded from Git and are not included in sanitized dashboard exports.

## Request Flow

1. The browser requests assessment history.
2. FastAPI loads the local saved report.
3. The assessment engine or stored summary is converted into dashboard data.
4. FastAPI returns only the compact summary and finding details.
5. The browser renders the dashboard.

## Security Boundaries

- Scanning is restricted to `target-demo/` and subdirectories.
- Report downloads omit the raw scanner report.
- Environment files and credentials are excluded from Git.
- Historical reports remain local and are not deleted.

## Public Deployment Mode

The public Docker deployment uses read-only demo mode. It serves a packaged, sanitized verified assessment and does not expose raw scanner reports or execute subprocess commands.

Live assessment execution requires separate controlled configuration, authentication, persistent storage, and approval outside this public deployment.
