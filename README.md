# JRBA Cybersecurity Analyst – Sembaruthi Pharmacy

Offline defensive analysis project for the synthetic JRBA Section 2 dataset. The scripts parse the supplied logs and emails, produce detection alerts and IOCs, review configuration risk using CVSS v3.1, and run automated tests. All addresses and domains are synthetic; do not use these techniques against systems without written permission.

## Requirements and setup

- Python 3.10–3.13
- pytest (`python -m pip install -r requirements.txt`)
- Standard library only for project modules; pytest for tests

Run every command from this repository's top folder. Do not commit `.venv/` or `out/`.

## Five required commands

| Command | Purpose | Output |
|---|---|---|
| `python triage.py` | Parse authentication and web logs, summarize the incident and group the timeline. | `out/timeline.csv` |
| `python detections.py` | Run six detections, evaluate brute-force thresholds and credential-stuffing results. | `out/alerts.csv` |
| `python phishing.py` | Score the four reported emails and collect phishing indicators. | `out/iocs.csv` |
| `python vulnreview.py` | Audit SSH/nginx settings and the two application findings using CVSS v3.1. | `out/risk_register.csv` |
| `python -m pytest -v` | Run the regression and module tests. | Test results in terminal / CI |

## Repository layout

`triage.py`, `detections.py`, `phishing.py`, `vulnreview.py`, `sec_utils.py`, `rules/` (six Sigma-style YAML rules), `tests/test_sec.py`, `.github/workflows/tests.yml`, `BUGS.md`, `INCIDENT_REPORT.md`, `data/` and `config/`.

## Validation snapshot

The supplied evidence produces 231 parsed authentication events, 6,294 web requests, two compromised SSH password logins, 19 alerts, four email verdicts (phishing / clean / suspicious / phishing), 9 phishing IOCs and 12 risk findings. The included local test suite currently passes 24 tests. These are local results; a green GitHub Actions badge/run can only be claimed after pushing to a public GitHub repository.

## Before submission

Create the public repository using the exact name `jrba-cyber-<RegisterNumber>`, push the project, verify the Actions run, and use your actual College Code, Register Number and name in the Google Drive folder. Complete the AI Usage Log with the exact prompts you personally typed and your own verification notes. Add the report and a demo video (maximum 3 minutes) to a Drive folder shared as “Anyone with the link – Viewer”. The GitHub and Drive links and the Google Form submission are not created by this local project.
