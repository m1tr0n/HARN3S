# Incidents & Prevented Failures

One line per incident: date, symptom, mechanical rule that catches it, and verification status.
- 2026-12-03: an edit to guard-docs added a call to `pendingDecisionText` before its import, so guard-docs failed closed on every protected write and locked itself. Rule: in a guard that checks its own edits, land the import first. Repaired 2026-12-04 (d4fe773, owner-approved). Verified: guard-docs probe, `npm test`.
