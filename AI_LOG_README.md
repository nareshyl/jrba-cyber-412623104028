# AI Usage Log completion note

The first row records the only verbatim prompt sent in this conversation. Rows 2–6 are intentionally blank: the assessment requires the exact prompts you personally typed, so inventing prompts or claiming checks you did not perform would be dishonest. Before submission, use the AI assistant for each task, paste each exact prompt and short answer into the Google Sheet, record the actual verification you performed, and mark Yes/Partly/No honestly. Rename the Google Sheet's first tab `AI_Log`.

Suggested prompts (type them yourself only if useful):
- Task 1: “Here are six synthetic OpenSSH auth.log lines. Explain which show failed login, accepted login and sudo privilege use. Does this regex capture invalid-user failures?”
- Task 2: “Which MITRE ATT&CK technique matches one IP trying many usernames slowly? Explain the tactic and distinguish password spraying from credential stuffing.”
- Task 3: “Explain SPF fail, DKIM none and DMARC fail, and what a pass does not prove. Check whether a look-alike sender domain can still be phishing.”
- Task 3: “Calculate this CVSS v3.1 vector using the official formula and show the intermediate impact and exploitability values.”
- Task 4: “Why does this failing test show that Python round() is not CVSS Roundup? Explain the smallest safe correction without rewriting the module.”
