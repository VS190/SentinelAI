# ARTEMIS Presentation Guide

**ARTEMIS**

**AI Agent Security Assessment Framework**

**Tagline:** Securing the Next Generation of Autonomous AI Agents.

## Recommended Length

Use 8 to 10 slides and 7 to 10 minutes.

## Suggested Slide Order

1. Title: ARTEMIS - AI Agent Security Assessment Framework
2. Problem: AI-agent security checks are difficult to interpret and present consistently
3. Solution: A local assessment dashboard with classification and evidence reporting
4. Architecture: Browser, FastAPI, assessment engine, HackMyAgent, and local reports
5. Demo: Start the dashboard and show the latest assessment
6. Results: 37 checks, 28 passed, 0 active, 68% coverage
7. Important interpretation: unevidenced failures are reported separately; external pass does not mean every category is examined
8. Safety: approved-target restriction and sanitized exports
9. Limitations: local demo target, no scanner expansion, not a compliance guarantee
10. Conclusion and future work

## What to Say

Keep the explanation simple:

- ARTEMIS is not a new scanner.
- It organizes HackMyAgent output into understandable metrics.
- Passed, active, suppressed, not applicable, unknown, and evidence quality are kept separate.
- The dashboard does not change or overwrite the raw assessment history.

## Verified Numbers to Use

- 37 total checks
- 28 passed
- 0 active
- 1 suppressed
- 8 not applicable
- 0 unknown
- 36 unevidenced failures reported separately
- 68% coverage
- Risk 0/100, Minimal
- Confidence 70/100, Medium
- HackMyAgent score 100
- External verdict Pass

Do not describe the 36 unevidenced failures as 36 individual scanner findings. The report records the count separately and does not identify each individual entry.

## Demo Setup

Before presenting:

1. Open a terminal in `C:\Users\sujay\SentinelAI\backend`.
2. Activate the virtual environment.
3. Start Uvicorn.
4. Open `http://127.0.0.1:8000`.
5. Confirm the dashboard shows the latest assessment.
6. Open the history view and one finding detail.

## Presentation Best Practices

- Use one screenshot per main feature.
- Explain risk and confidence as different measures.
- Call out coverage limitations rather than hiding them.
- Use only the verified numbers listed above.
- Do not show raw scanner reports or credentials.
