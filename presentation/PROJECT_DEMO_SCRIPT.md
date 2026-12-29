# ARTEMIS Project Demo Script

**AI Agent Security Assessment Framework**

**Securing the Next Generation of Autonomous AI Agents.**

## Before the Presentation

1. Open terminal:
   ```powershell
   cd C:\Users\sujay\SentinelAI\backend
   .\.venv\Scripts\Activate.ps1
   uvicorn app.main:app --reload
   ```
2. Open `http://127.0.0.1:8000`.
3. Keep API documentation open at `http://127.0.0.1:8000/docs` as a backup.

## 1-Minute Opening

"ARTEMIS is a dashboard for interpreting AI-agent security assessment results. It does not replace a scanner. It takes HackMyAgent output and presents it in a consistent, understandable way."

## 4-Minute Dashboard Demo

1. Show the overview page.
   - "The dashboard summarizes risk, confidence, coverage, and check count."
2. Point to the classification panel.
   - "These 37 checks are classified into passed, active, suppressed, not applicable, and unknown."
3. Point to the 28 passed and 0 active values.
   - "The demo assessment reported no active findings in the tracked classification."
4. Point to unevidenced failures.
   - "The scanner reported 36 unevidenced failures as a separate evidence-quality metric."
5. Point to coverage.
   - "Coverage is 68 percent. Unexamined categories are not presented as secure."
6. Open finding details.
   - "The table allows individual entries to be inspected without showing a raw report."
7. Open assessment history.
   - "Each saved assessment remains available as a separate history item."

## 2-Minute Results Explanation

"The assessed demo has 37 total checks: 28 passed, 1 suppressed, 8 not applicable, and 0 unknown. It has 0 active findings, 68 percent category coverage, an ARTEMIS risk score of 0 out of 100, and a medium confidence score of 70 out of 100."

"HackMyAgent gave the assessment an external score of 100 and a Pass verdict. Unevidenced failures are still reported separately because external pass and evidence coverage are different measures."

## Closing

"ARTEMIS provides a clear assessment layer, a history view, and a sanitized export. The system is intentionally limited to the approved demo target and does not expose raw scanner reports."
