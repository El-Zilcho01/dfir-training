# Triage note: <case-id> <short title>

| | |
|---|---|
| Opened (UTC) | |
| Analyst | |
| Environment owner / authorization | <who; what you may query; containment pre-authorized? default NO> |
| Trigger | <alert / report / hunt hypothesis — raw text quoted below, treated as untrusted> |
| Data sources & retention | <e.g. Defender AH 30d; Sentinel workspace Nd; UAL; IdP logs via owner (supplied)> |
| Time zones | <source → UTC offsets> |
| Status | open / contained-pending-verification / closed |

## Trigger (verbatim)

```
<paste alert / email headers / ticket text>
```

## Investigative questions

| # | Question | Answer | Label |
|---|---|---|---|
| Q1 | True positive? | | |
| Q2 | Initial access? | | |
| Q3 | Actions on objective? | | |
| Q4 | Other affected identities / devices? | | |
| Q5 | Still active? Cleanup complete? | | |
| Q6 | Root cause / missing control? | | |

## Hypotheses

| Hypothesis | Supporting | Against | Deciding observation | Status |
|---|---|---|---|---|

## Query log

Every query that supports a timeline row, finding or negative. IDs are cited elsewhere as `Q-nnn`.

### Q-001
- Ran (UTC): 
- Where: <Defender AH | Sentinel workspace | ...>
- Window covered: <from–to>   Retention limit: <n days>
- Purpose: 
- Result summary: <n rows; key values>   Export: <path, hash>
```kql
<exact query text>
```

## Negatives

| Claim | Query | Coverage shown | Positive control | Grade (strong/weak/none) |
|---|---|---|---|---|

## Supplied evidence

| From | Received (UTC) | What / window / fields | Used for |
|---|---|---|---|

## Open items

| Item | Data that would close it | Owner |
|---|---|---|
