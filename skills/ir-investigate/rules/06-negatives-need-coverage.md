# A negative only counts if the data could have shown a positive

**Rule.** "No results" is a finding only when you've shown the query *could* have returned the thing
you were looking for: the table is ingested, the devices are onboarded, the time window is within
retention, and the field you filtered on is populated.

**Why.** The most common false all-clear in hunting is a query against a table that isn't
collected, a device that isn't onboarded, or a window that has already rolled out of retention.
These return zero rows exactly the way a clean environment does.

**When.** Any time a write-up says *not found*, *no evidence of*, *no lateral movement*, *no
exfiltration* or *contained*.

**How.** Record coverage alongside every negative:

| Check | Example |
|---|---|
| Table exists and has recent rows | `<Table> \| where Timestamp > ago(1d) \| take 1` |
| Scope covered | which devices / users / mailboxes are in the data, and which aren't |
| Window vs retention | "query covered 30 days; Defender advanced hunting keeps 30 days" |
| Positive control | a known event of the same kind that the query *does* return |
| Mechanism | why the absence means what you claim (e.g. "outbound blocked by proxy policy X", not just "nothing seen") |

**Ways a negative goes blind that look exactly like a clean result:**
- A table, connector or log source that isn't ingested or provisioned. Run a positive control: the
  same query against a contact you *know* happened. If that returns nothing, the source is blind and
  every negative built on it is void.
- A lookback shorter than the campaign. Many shared hunt packs default to the last 30 days.
- An export scoped to one direction or mailbox (inbound only, one user) when the question is broader.
- The wrong container: a directory, partition or workspace that is genuinely empty while the data
  lives somewhere else.
- **Missing *expected* rows.** A cached web asset makes no new network connection, encrypted traffic
  hides URLs, and inbound connections may be deduplicated. "The page's assets aren't in the network
  log" does not prove the page didn't load.
- Logs that rolled over. A noisy audit source can roll the security log past the incident window.
- Activity that never touches your telemetry, e.g. mail sent to an external personal mailbox.
- The tool union-ing a missing table "fuzzily" and returning an empty set without error.

Grade the negative: **strong** (coverage shown and positive control returns), **weak** (coverage
partial or no control), **none** (coverage unknown). Report the grade.

Hold negatives to the same standard as positives (see `01-challenge-both-directions.md`).
