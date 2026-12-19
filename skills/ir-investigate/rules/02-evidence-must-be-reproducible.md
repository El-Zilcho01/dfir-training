# Evidence must let a reviewer re-derive the claim

**Rule.** Record the *request*, not only the result. Every finding cites the exact query or command,
where it ran (portal, workspace, tenant), the time window it covered, when it ran, and where the
output was saved.

**Why.** A month later, a finding nobody can re-derive looks the same as one that was made up.
Results get moved, edited and overwritten. Log retention also expires, so the saved output may be
the only copy that will ever exist.

**When.** Every time an observation supports a finding, a timeline entry or a negative.

**How.**
- Save the query text verbatim alongside its exported result. Use the query-log block in
  `templates/triage-note.md`.
- Record the time window the query covered *and* the data's retention limit (a 30-day lookback
  can't show something from day 31).
- Export results that matter (CSV/JSON) and note a hash of each export when chain of custody matters.
- When a value comes from a screenshot or a colleague's message, say so. That is supplied evidence,
  not analyzed evidence (see `03-analyzed-vs-supplied.md`).
- If a claim has nothing behind it you can point to, write it as a hypothesis, not a finding.
- **Save zero-row results too**, with the query and window. An empty export is the evidence behind
  a negative.
- **Normalize every time to UTC** and state the conversion. Exports often carry no time-zone marker.
  Pin it down with anchors (a known logon/logoff, a portal probe query, an external timestamp such
  as a sandbox scan) instead of assuming.
- **Before publishing, check the narrative against the evidence.** Every stated count, port, state
  and time must match the artifact it cites. One mismatch makes a reviewer doubt everything else.
- If you edit a file that a finding cites, re-record the observation. Don't let the citation silently
  point at changed content.
