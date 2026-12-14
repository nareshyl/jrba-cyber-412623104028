# Incident Report – Sembaruthi Pharmacy

## Summary
On 18 November 2026, an external source repeatedly attempted SSH passwords against `pharm-web01` and then authenticated successfully as `backup`. The same source later authenticated as `support`; a new local `support` account was created. Web logs also show probing for exposed files and application weaknesses. The evidence confirms unauthorised access, but the supplied logs do not prove exactly which customer records were viewed or copied.

## Timeline
| First (IST) | Last (IST) | Source | IP | Activity | Count | Detail |
|---|---|---|---|---|---:|---|
| 2026-11-17 22:14:02 | 2026-11-17 22:14:54 | web | 203.0.113.77 | GET 404 | 14 | `/.env` |
| 2026-11-17 22:14:58 | 2026-11-17 22:15:06 | web | 203.0.113.77 | GET 500 | 3 | `/product?id=1%27%20OR%20%271%27=%271` |
| 2026-11-17 22:15:10 | 2026-11-17 22:15:14 | web | 203.0.113.77 | GET 400 | 2 | `/static/../../../../etc/passwd` |
| 2026-11-17 22:15:18 | 2026-11-17 22:19:31 | web | 203.0.113.77 | GET 200 | 3 | `/search?q=%3Cscript%3Ealert(1)%3C/script%3E` |
| 2026-11-18 02:10:03 | 2026-11-18 02:17:23 | auth | 203.0.113.45 | failed | 41 | `root` |
| 2026-11-18 02:19:07 | 2026-11-18 02:19:07 | auth | 203.0.113.45 | accepted | 1 | `backup` |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | sudo | 1 | `/usr/sbin/useradd -m -s /bin/bash support` |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | new_user | 1 | `support` |
| 2026-11-18 02:22:05 | 2026-11-18 02:24:10 | auth | - | sudo | 2 | `/usr/bin/passwd support` |
| 2026-11-18 02:47:30 | 2026-11-18 02:47:30 | auth | 203.0.113.45 | accepted | 1 | `support` |
| 2026-11-18 10:05:12 | 2026-11-18 10:05:12 | auth | - | sudo | 1 | `/usr/bin/systemctl restart nginx` |

The complete grouped timeline is generated in `out/timeline.csv`. The final sudo restart row is not established as attacker activity: it has no source IP and could be routine administrator maintenance; verify it against the change record and administrator. (The CSV includes the full 11-row timeline.)

## Impact
The evidence shows successful password authentication for `backup` and `support`, and creation of a local `support` account. This establishes account and server access. The logs provided do not establish whether prescriptions, customer details, medicine orders, or payment information were read or exfiltrated. Preserve application, database, backup and cloud audit logs before making that determination.

## Containment
Within the first hour, isolate `pharm-web01` from public access while preserving evidence; disable `support` and any unapproved account; disable password SSH authentication after confirming working key-based administrator access; rotate credentials and SSH keys for `backup`, `support` and privileged accounts; revoke active sessions; block the confirmed source at the perimeter; and notify the incident lead. Keep a forensic copy of logs and disk state.

## Eradication and recovery
Remove unauthorised accounts, persistence and unknown SSH keys; inspect sudo history, cron jobs, systemd units, web roots and application deployments; patch the vulnerable search and product endpoints; deploy parameterised SQL and output encoding; restore from a known-good image if integrity cannot be established. Rebuild access using named accounts, least privilege, key-only SSH and MFA where available. Validate the server before restoring traffic and monitor it closely.

## Lessons learned
The 41 failures followed by a successful password login are materially more serious than failures alone: they indicate that an account may have been guessed or compromised. Alert on the sequence, not just raw failure volume. Enforce key-only SSH, rate-limit `/api/login`, monitor new local accounts, protect secrets from web exposure, and train staff to report look-alike-domain email.
