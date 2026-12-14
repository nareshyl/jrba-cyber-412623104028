# CYBER_<RegisterNumber>_Report – Draft for Google Docs

## 1. Project Summary
I analysed the synthetic Sembaruthi Pharmacy authentication logs, web requests, four reported emails and SSH/nginx configuration. I built Python parsers, six detection rules, phishing/IOC analysis, CVSS risk scoring and regression tests. Repository: **add your public GitHub URL after creating `jrba-cyber-<RegisterNumber>`**.

## 2. Log Triage and Incident
The parser identified 231 authentication events: 162 failures, 64 accepted logins and 93 invalid-user attempts. The web parser identified 6,294 requests from 313 IPs, including 738 client errors and 14 server errors. Two external password logins from `203.0.113.45` followed 41 failures: `backup` at 02:19:07 and `support` at 02:47:30 on 18 November 2026. A `support` local account was also created. This is strong evidence of account compromise, although the supplied records do not prove data exfiltration.

| IP | Internal or external | What it was | Action |
|---|---|---|---|
| 203.0.113.45 | External | 41 SSH failures followed by successful password logins | Block, investigate, rotate credentials and preserve evidence |
| 198.51.100.23 | External | Slow password spray across 24 usernames | Block/rate-limit and monitor for later success |
| 198.51.100.9 | External | 14 failed SSH attempts; no success in this evidence | Block or rate-limit and monitor |
| 10.20.0.31 | Internal | Office workstation with 8 failures; likely user error, not automatically an attack | Confirm with staff; do not blindly block |
| 198.51.100.110 | External | Four failures; insufficient evidence for brute force | Monitor and correlate with other activity |

A successful login after repeated failures is more serious than failures alone because it suggests a password may have been guessed or compromised. Failed attempts may be noise; a later accepted session proves access was obtained.

See `INCIDENT_REPORT.md` for the incident timeline, impact and response steps.

## 3. Detections and ATT&CK Mapping

| Rule | ATT&CK | Why it fits |
|---|---|---|
| SSH_BRUTE_FORCE | T1110.001 – Password Guessing | One source repeatedly guesses passwords for an account. |
| SSH_PASSWORD_SPRAY | T1110.003 – Password Spraying | One source tests many usernames over a longer window. |
| LOGIN_AFTER_BRUTE_FORCE | T1078 – Valid Accounts | The attacker subsequently uses a valid account. |
| NEW_LOCAL_ACCOUNT | T1136.001 – Create Account: Local Account | A new local server account is created. |
| WEB_CREDENTIAL_STUFFING | T1110.004 – Credential Stuffing | Repeated login failures target the shop login endpoint. |
| WEB_ATTACK_PATTERN | T1190 – Exploit Public-Facing Application | Requests probe public web paths for exploitable weaknesses. |

| 5-minute brute-force threshold | TP | FP | FN | Precision | Recall |
|---:|---:|---:|---:|---:|---:|
| 3 | 2 | 16 | 0 | 0.11 | 1.00 |
| 5 | 2 | 1 | 0 | 0.67 | 1.00 |
| 10 | 2 | 0 | 0 | 1.00 | 1.00 |
| 20 | 1 | 0 | 1 | 1.00 | 0.50 |

I recommend threshold 10 for this dataset: it catches both confirmed brute-force IPs with no false positives. Threshold 5 also alerts on the office workstation `10.20.0.31`, a false positive in this scenario. Threshold 20 misses one confirmed attacker. A false positive can come from a staff member repeatedly mistyping a password. A blind spot is a distributed or very slow attacker who stays below per-IP thresholds; add account-based and distributed-source correlation.

The credential-stuffing detection found 12 IPs with perfect precision and recall against the supplied ground truth. Two successful POST logins came from `198.51.100.53` and `198.51.100.58`. Treat those accounts as potentially compromised: force password resets, revoke sessions/tokens, review order and prescription access, and notify affected customers under the incident process.

## 4. Phishing and Risk Review

| Email | Verdict | Two strongest reasons |
|---|---|---|
| mail1.eml | Phishing (20) | SPF and DMARC fail; look-alike/foreign sender and dangerous HTML attachment also contribute. |
| mail2.eml | Clean (0) | SPF, DKIM and DMARC pass; no scoring indicators were found. |
| mail3.eml | Suspicious (4) | SPF softfail and DMARC missing; score remains below phishing threshold. |
| mail4.eml | Phishing (6) | Sender uses a look-alike domain and link indicators; authentication passes for the sender's own domain. |

Mail4 passes SPF, DKIM and DMARC because the sender controls the look-alike domain and configured its authentication correctly. Those controls establish that the message was authorised by that domain; they do not prove that the domain is the real pharmacy. Mail1's bottom-most Received header identifies `203.0.113.45`, the same source as the SSH break-in, linking the reported email to the server incident. Staff should (1) inspect the actual sender domain, not just the display name, (2) avoid opening unexpected attachments or links and report them, and (3) verify urgent payment or account requests through a known phone number or internal channel.

Top risks, ranked by the generated register:

| Risk | Score | Remediation |
|---|---:|---|
| APP-2 SQL text in `/product?id=` causes HTTP 500 | 9.8 Critical | Use parameterised SQL and validate the product ID as a number. |
| SSH-2 password authentication enabled | 9.1 Critical | Disable password SSH authentication after verifying key-based access. |
| SSH-1 root login enabled | 8.1 High | Set `PermitRootLogin no`. |
| WEB-1 nginx directory autoindex enabled | 7.5 High | Disable directory listing. |
| WEB-3 no login rate limit | 6.5 Medium | Apply request limits to `/api/login`. |

The two most relevant access-control changes to prevent this observed SSH sequence are key-only SSH (SSH-2) and an explicit `AllowUsers` list of approved administrator accounts (SSH-6). The application SQL issue remains a separate critical risk and must also be fixed promptly.

## 5. Bug Fix Summary
The hardest bug was CVSS Roundup: Python's ordinary rounding understated scores such as 4.02 and 7.51. I reproduced the discrepancy with focused tests and changed the helper to round upward to one decimal, then reran the full suite. **Paste a screenshot of your successful GitHub Actions run here after pushing.**

## 6. Next Improvements
I would add account-centric and distributed-source detections, then correlate email IOCs with web and authentication events. I would also add application/database audit logging and a tested recovery runbook.

## 7. AI Use Declaration
ChatGPT assisted with implementing and reviewing the Python modules, detection logic, tests and documentation. I ran the scripts against the supplied synthetic files and checked the output against the PDF's “Check yourself” values; I will personally verify every result and complete the AI log with the exact prompts I enter.

---

**Submission items still requiring your personal account details/actions:** register number and college code in filenames/folder/repository, public GitHub push and green Actions URL, completed AI Usage Log with at least six exact prompts, Google Doc/Sheet, demo video, Drive sharing link and Google Form submission.
