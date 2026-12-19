---
name: ir-identity-m365
description: Reference for the log-analysis, malware-forensics and purple-team agents. Offline log/export analysis only; never touches a live target and grants no scan authority. Investigate Microsoft 365 / Entra ID identity incidents. Covers suspected account takeover, AiTM or session-token theft, password spray, MFA fatigue, OAuth/illicit consent, inbox-rule and BEC activity, and suspicious sign-ins in federated or cloud-auth tenants. Use with the ir-investigate skill. Includes sign-in/audit field semantics that are commonly misread and paired Sentinel + Defender XDR queries.
---

# Identity investigations (Microsoft 365 / Entra ID)

Use this together with `../ir-investigate/SKILL.md` (read it first). Its rules in
`../ir-investigate/rules/` apply here, and "rule NN" below refers to them. This module adds the
identity-specific flow, the judgment rules that identity cases keep getting wrong, the field
semantics (`reference/field-semantics.md`) and the query library (`queries/`).

## Flow

1. **Hash and scope the input.** Typically sign-in exports (interactive, non-interactive, auth
   details), audit logs, unified audit log, Defender incident. Record the source, window and hash.
   Normalize every timestamp to UTC first. Portal exports are often in local time.
2. **Which log is authoritative for this account?** Read `Authentication method detail` /
   the incoming token type. **Cloud auth (password hash sync):** Entra is authoritative.
   **Federated:** the real authentication happens at the external IdP, and Entra only sees its claim.
   Populations differ inside one tenant (e.g. one population federated, another cloud-auth).
   See rule 03 (analyzed vs supplied).
3. **Baseline the user** (home ISP/ASN, mobile carrier, devices, user agents, usual session IDs)
   *before* flagging anything.
4. **Split** successes from failures and interactive from non-interactive. Token use shows up
   in the *non-interactive* log.
5. **Read auth details row by row:** method, step result, and which requirement was satisfied by what.
6. **Run the mechanism tests before any verdict** (rules I-1 to I-3 below).
7. **Verify every source IP's ownership** before attributing (rule 04).
8. **Scope post-access activity layer by layer.** For each layer, decide: **got / tried and
   blocked / not attempted / unverifiable**. Cite the query for each.
   Layers: mailbox (MailItemsAccessed, Send, inbox rules, deletes), files, search, Graph activity,
   app consent / service principals, auth-method registration, roles and privilege, Teams apps.
9. **Widen to the tenant** only after the per-account mechanism is settled. Find other victims by a
   *behavioral* signature, not an IP list. Include mailbox-audit operations, because sign-in hunts
   miss mailbox-only victims.
10. **Write the deliverables** (`../ir-investigate/templates/`). For impact, use a
    "got / tried / not assumed" table and credit only the controls you actually observed working.

## Judgment rules (identity)

**I-1 · Read the federation artifact as ambiguous until tested.**
`Single-factor` + "requirement satisfied by claim in the token" + unbound token + no MFA method
shown is how **every** federated sign-in looks. It neither proves token theft nor clears it.
Decide with two tests:
- **Session-ID test:** is one Session ID presented from different devices, providers *and*
  countries, or shared between the victim's home line and a proxy? → replay.
- **IdP corroboration:** ask the IdP owner whether the IdP recorded a real authentication with a
  second factor *in the same second*. Present → credential + one-time-code compromise (phished in
  real time). Absent + shared Session ID → replay.
Both errors happen in practice: calling relayed credentials "token replay", and calling replay
"benign federation". Ask for the IdP record before concluding. Its absence leaves the verdict at *probable*.

**I-2 · Replay vs VPN exit rotation.** One Session ID across many IPs *inside one commodity
VPN pool* is the VPN app rotating exits. Two providers in two countries is replay. Check the app
mix (routine mobile polling vs interactive web mail plus mail reads) before deciding.

**I-3 · Mechanism decides remediation.** Replay → revoke sessions and refresh tokens, token
binding, session lifetime, then find where the token came from (AiTM page vs infostealer).
Relayed credentials + one-time code → revocation doesn't stop the next login; the fix is
phishing-resistant factors and not delivering codes to the mailbox they protect. A password change
the attacker was present for (e.g. an expiry-forced change) doesn't help.

**I-4 · Some "failures" mean the password was right.** Codes `50074 50076 50079 50158 500121`
(MFA required/interrupted) and CA blocks (`53003`, `50131`) from spray sources mean the **first
factor succeeded**. Treat that password as burned and reset it today. Run the near-miss query
(`queries/sentinel-spray-near-miss.kql`) before declaring any spray "failed".

**I-5 · A clean sign-in log doesn't settle consent abuse.** An OAuth consent phish needs no
password. Settle the consent question only from audit logs (consent to application, delegated
permission grants, service principals and their credentials or owners). Until then, write "no
evidence of consent abuse, not yet tested".

**I-6 · Vendor titles are hypotheses; a first-party client ID is not a consented app.** Spray
tools rotate Microsoft first-party client IDs (Azure CLI, Azure/AAD PowerShell, sync client, Office
home) over ROPC. A "suspicious app: Azure CLI" alert may be the attacker's sign-in client, not an
app the victim consented to. Refute or confirm each part of the alert title separately.

**I-7 · Find the real target.** Rank sprayed accounts by **distinct source IPs**. Many sources →
genuinely targeted. A single source → probably the user mistyping. The alerted user may be one of hundreds.

**I-8 · No "user does not exist" errors means they hold a valid user list.** A large spray with
zero `50034` was run from a harvested valid user list. Chasing where that list came from is part of root cause.

**I-9 · Block by CIDR, never by ASN** (rule 04). Run `queries/sentinel-asn-shared-use.kql` first.

**I-10 · Accessed ≠ read ≠ exfiltrated.** Mailbox-access events without item detail (licence-
dependent) mean "contents exposed, item list unrecoverable". Audit rows whose client IP is in the
mail provider's own backend range record *that* access happened, not who did it. Attribute by
correlating with the actor's session.

**I-11 · Routine noise vs attacker action: recurrence, IP, session.** An operation that recurs all
month from the home IP in the same session is client background behavior. External forwarding
may be sanctioned in some tenants. Ask before flagging it.

**I-12 · Don't assume the impact ceiling.** Verify the account has no roles, eligible
(PIM) roles, privileged groups or delegations before writing "nothing to escalate into". Prove
whether the last attacker session was hands-on (interactive sign-in followed by mail access within
a minute) or just token refresh.

**I-13 · Hybrid containment.** A cloud-only disable of a synced account is undone by the next sync.
Disable the on-prem object. Check the window between the two for activity.

**I-14 · External-IdP persistence is the usual blind spot.** Remembered-browser / trusted-device
records at an external IdP are portable, are not bound to an IP or device, and survive password
resets and Entra token revocation. Ask the IdP owner about trusts enrolled during the incident window
before closing. If one-time codes are delivered to the mailbox they protect, one mailbox compromise
makes every later code self-servable.

**I-15 · Same playbook ≠ same operator** (rule 04). Behavioral links that survive IP rotation (a
distinctive action seconds after first access, seen in two incidents) are stronger than shared
infrastructure *families*.

## Queries

`queries/` has paired files: `sentinel-*.kql` (`TimeGenerated`, workspace retention) and
`defender-*.kql` (`Timestamp`, 30-day advanced hunting). Each file header says what question it
settles and what a hit means. Practical notes:
- One query per run. In the Defender portal a **blank line ends the query**, so the Defender files
  contain none. Hand queries over as files; copying out of chat often breaks them.
- `let` statements come first and end with `;`.
- Check a table has data before trusting an empty result (`<Table> | where TimeGenerated > ago(7d) | count`).
  Graph activity logs and the Defender sign-in table are often not provisioned.
- Don't filter on Identity Protection risk fields in a federated tenant. They may be blank.
- Operation/ActionType strings sometimes carry a trailing period. Use `has`/`has_any`, and list
  actual values with `distinct` first.
