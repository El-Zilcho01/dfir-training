---
name: ir-endpoint-defender
description: Reference for the log-analysis, malware-forensics and purple-team agents. Offline log/export analysis only; never touches a live target and grants no scan authority. Investigate Windows endpoint incidents with Microsoft Defender for Endpoint data (advanced hunting or device-timeline exports). Covers user-executed initial access (ClickFix / fake-CAPTCHA / Run-dialog paste), malware droppers, persistence (WMI event subscriptions, scheduled tasks, Run keys, services), web shells on IIS or other web servers, privilege escalation, credential harvesting and lateral movement, static triage of scripts and documents, and IOC/advisory-driven hunts. Also covers decoding obfuscated commands (including decimal-integer IPs), building IOC lists, and deciding whether cleanup is complete and an isolated host can be released. Use with the ir-investigate skill.
---

# Endpoint investigations (Microsoft Defender for Endpoint)

Use this together with `../ir-investigate/SKILL.md` (read it first). Its rules in
`../ir-investigate/rules/` apply here, and "rule NN" below refers to them. This module adds
endpoint flows, endpoint judgment rules, telemetry semantics (`reference/telemetry-semantics.md`)
and the query library (`queries/`).

You may have live advanced hunting, or only an offline **device-timeline export** (CSV) handed over by a SOC.
Say which in the triage note. From an offline single-device export you **cannot** answer fleet or
tenant questions. Deliver those as queries for someone else to run, and say so.

## Common opening (every endpoint case)

1. **Pin the evidence:** row count, time span, host, hash. **Settle the time zone** (exports
   usually carry no marker; use logon/logoff and external timestamps as anchors).
2. **Find the execution pivot, not the alert.** The first process creation that starts the chain
   matters more than whichever alert fired.
3. **Rebuild the process tree** by chaining process ID **and** creation time (PIDs are reused).
4. **Walk backwards** to how it started, **forwards** stage by stage. For each stage, find
   a process row, a network row and a file row. A command line alone is an attempt (rule 10).
5. **Write the "ruled out as benign" list** for every other alert in the window.
6. **Response state from the data itself:** isolation, remediation and AV actions. Then build the
   artifact × removal table (rule 11).

## Flow A: User-executed initial access (Run-dialog paste / fake verification page)

1. **The parent process proves user execution.** A `cmd`/`powershell`/LOLBin whose parent is
   `explorer.exe` was launched from the Run dialog by the user. One whose parent is the browser
   suggests an exploit. Corroborate with the **RunMRU** registry write (holds the pasted command) or an
   explorer **clipboard-read** event a second or two before launch. State the conclusion
   explicitly: "parent is explorer, not the browser, so the user pasted and ran it".
2. **Walk back to the lure** using the browser's connection rows in the 30–60 s before the paste.
   Classify each hop: legitimate site / possible injection point / redirector / lure page / lure asset.
   If the export has no file-origin or referrer data, the chain is **inferred from order**. Label it so.
3. **Decode the command as text.** Common obfuscation: caret insertion (`f^i^n^g^e^r`), building
   a binary name by string indexing (`%a:~3,1%`), and a trailing pad of characters that pushes the
   payload out of view in the Run box. Put the decoded form next to the raw one in the timeline.
4. **Forward, stage by stage:** LOLBin fetch → *did it connect?* → dropped file → script host (use
   AMSI content captures to recover script bodies) → second stage → install path → persistence →
   C2 → recon.
5. **Grade the outcome** (rule 10): blocked before execution / user executed, payload contained /
   executed with persistence / hands-on-keyboard. C2 established with an interactive-shell
   capability means you *assume* hands-on activity in that window.
6. **Bound the hands-on window:** first C2 success → isolation. After isolation, check for repeat
   C2 or logons that would fire persistence.
7. **Widen:** same user (credentials and sessions exposed in the browser, including personal
   webmail; check sign-ins with `../ir-identity-m365/`), same fleet (hunt the obfuscation
   pattern, LOLBin + port, install directory, Run-key shape, MSI-from-URL), and the referrer
   (a ranked hypothesis table: injected third-party site / mail link / ordinary browsing, each with its test).

**Traps:**
- **The site visited just before the lure is not an indicator because of timing.** Test it
  passively. Name the deciding host-side test (browser history `from_visit` chain). Don't block it
  or notify its owner until that test is done.
- **Missing network rows for a page's assets don't prove it didn't render** (cache).
- **Legitimate admin pastes look identical.** IT sometimes tells users to paste a one-liner. Check
  where it went (internal/vendor, signed, high prevalence), whether a helpdesk ticket exists, and
  whether many staff devices ran it the same day.

## Flow B: Persistence (WMI event subscriptions, scheduled tasks, Run keys, services)

1. **Read the object definition verbatim.** For WMI, that's three objects in `root\subscription`:
   the event filter (WQL query), the consumer (ActiveScript or CommandLine), and the binding, plus
   timer instructions and the creator SID. Generic names ("updater", "cleanup") and odd casing
   (`POWeRShell`) are evasion, not evidence the object is benign.
2. **Decode the payload yourself** before accepting anyone's verdict (rule 05). Judge it on behavior.
   Novel C2 often has no reputation hits at all.
3. **Resolve the creator SID to an account** from the host's own security log (or directory
   identity tables). Don't stop at a SID.
4. **Prove it fired** (rule 10). ActiveScript consumers run in `scrcons.exe`. A firing shows as an
   explicit-credential logon by scrcons, then a network logon, then a logoff within milliseconds,
   in the creator's context. scrcons is short-lived and often missing from point-in-time process snapshots.
5. **Write the gap list** of what the evidence can't show: did the download/load succeed (network
   and script-block logging present?), when was it created, how often does it fire, how far back do
   the logs go.
6. **Pivot to the account.** Assume credential compromise, not insider, until shown otherwise.
   Run the account fleet-wide (sign-ins, device logons, process/WMI/network events in that SID's
   context, directory changes) plus **read-only** directory checks (attributes, recursive groups,
   replication metadata showing who changed what).
7. **Remediation:** preserve the WMI repository and export the objects, then remove only the named
   filter, consumer and binding (rule 11). Recommend reimaging after an in-memory payload.

**Traps:** management agents create legitimate subscriptions and tasks on hundreds of hosts.
Baseline by creator and prevalence, then examine the outliers. A clean Autoruns output from an
investigation package may cover only the registry, not WMI.

## Flow C: Web shells

**With Defender on the server (IIS):**
1. **Confirmation triad:** the web worker (`w3wp.exe`) writes a script into an upload folder →
   the compiler (`csc.exe`) runs under Temporary ASP.NET Files → the worker spawns `cmd`/`powershell`.
   The compiled `App_Web_*.dll` persists and can be decompiled later.
2. **Classify every command into stages:** discovery, config/credential harvest (connection
   strings, backup configs), database access, privilege-escalation attempts, internal recon,
   directory/AD CS enumeration, spray, Kerberoast, share hunting.
3. **Privilege comes from process integrity, not intent.** The shell runs as the app-pool identity.
   SYSTEM is confirmed only when a process at System integrity appears in that lineage. "AV
   quarantined the tool" does not mean escalation failed. Look for the attacker switching technique.
4. **Trace credential sources:** config files and hard-coded strings → database login → password
   columns. Spray attempts using *specific* per-user passwords mean the passwords were harvested.
5. **Lateral movement outcomes live on the targets** (rule 10): domain controller, IdP, SSH and
   database logs. Failures on the source host only show attempts.
6. **The attacker's IP for an HTTPS shell usually comes from IIS, not Defender.** Defender sees no
   URIs over TLS and dedupes inbound connections. In IIS logs: `c-ip` on requests to the shell path
   (or `X-Forwarded-For` behind a balancer), query strings show GET commands verbatim, **POST
   bodies are never logged** (commands "disappear" when the operator switches to POST), `sc-bytes`
   sizes the output, and a blank `cs-username` means anonymous. Confirm the reading against a known
   authenticated request in the same log. Parse each log file's `#Fields` header, because the layout changes.
7. **Find the upload vector.** Look for the request that created the file, and probing before it
   (marker files guessed at several paths, a harmless canary script, then the real shell).
8. **Bound exfiltration route by route** (rule 10): shell output, direct GETs of webroot files,
   staged-then-fetched files, tunnels, outbound internet.
9. **Recover and read the files as text** (shells, tunnel pages, attacker scripts). Distinguish
   files the attacker *brought* (inputs) from files staged for exfiltration.
10. **Directory side:** GPP passwords in SYSVOL read shortly before a local-admin credential is first
    used, AD CS template enumeration (review ESC paths), Kerberos service tickets issued to the
    compromised host for user accounts with SPNs (Kerberoast; rotate those accounts).
11. **Containment time from host logs** (NIC down, last inbound request), not from the last alert,
    because alerts trail commands that were already running.

**Access log only (no endpoint telemetry, e.g. shared hosting):** count hits per known upload
vector and split by status. **Identical response sizes for the same marker across different parameter
names = commands executed.** Separate mass-exploitation noise from the operators who actually got a 200
from a shell path. On a later re-check, 404 = file gone, 403 = execution blocked (the file may
remain). Cleaning shells doesn't remediate: compare the installed component version against the fixed version.

**Traps:**
- The obvious IP may be the load balancer, your own scanner, or a responder. Exclude each with
  evidence (rule 04).
- The security event log may have rolled before the incident window. Check coverage, then ask the
  domain controller.

## Flow D: Static triage of a script, sample or document

Never execute or render it. Never fetch its URLs.
1. Header: handling statement, what was received vs missing (e.g. "the lure itself was not provided").
2. Hash it, and record server headers if downloaded. Keep the sample out of shared or tracked storage.
3. **Peel layers by reading.** Identify the download-and-execute primitive. Decode obfuscated
   addresses yourself and round-trip them (decimal-integer IPs: `a = N>>24 & 255` …). List each
   behavior (hidden window, TLS forcing, spoofed user agent, retry loop, Mark-of-the-Web removal,
   silent installer, self-delete). Each one becomes a hunt signature.
4. **Documents:** count active-content keys (`/JS /JavaScript /OpenAction /AA /Launch /EmbeddedFile
   /RichMedia /XFA /AcroForm`) in the raw **and** decompressed file. List every link target and
   check for QR codes or image overlays. Compressed fonts and images explain high entropy.
5. **In-the-wild check, passive.** Is this our node or theirs (rule 05)? A different node is a *new*
   indicator to share back.
6. IOC table with confidence and action per row, **including exclude rows** for known-wrong values.
7. A **corrections block at the top**, kept after the fix.

**True-positive questions are answered at the layer that can show them:** credential theft from
identity sign-ins, "still on disk" from file-lifetime events, "was it detected" from the alerts table.

## Flow E: Advisory / IOC-driven hunt

1. Open as its **own case** (rule 08). Read-only queries only. Isolation, file collection, live
   response or touching the actor's infrastructure each need separate authorization.
2. **Review any shared hunt pack against the advisory before running it.** Common gaps: a lookback
   shorter than the campaign; no rename-proof pivots (code-signing signer/serial, PE version info);
   hashes matched on one table or one hash type only (SHA256 is often blank, so match SHA1/MD5 and
   initiating-process hashes too); persistence matched only on a literal path (task XML uses
   environment variables, and encoded-PowerShell task wrappers hide the path); exclusive end dates
   that drop the last day. Keep the vendor pack unmodified and write fixes separately.
3. Order: **existing alerts → coverage → exact IOCs → signer → network (URL, then DNS/inspected
   connections) → files → process behavior → scheduled tasks → registry → review-only
   generalizations** (naming-scheme regex, signer vs claimed company, rarity).
4. **Run coverage queries first** and a **time-zone probe** for the console.
5. **Save every export, including empty ones**, before interpreting it.
6. **Attribution standard:** call a hit only with family-specific evidence (hash, signer, PE
   metadata, family path, C2 from a primary source). Behavioral overlap is only a lead.
7. **For each hit:** delivery → execution → C2 → persistence → file lifetime → identity follow-on.
8. Report negatives graded with coverage (rule 06), never as "environment clean".

## Judgment rules (endpoint)

- **E-1** A command line is an attempt. Only a connection or file event shows success (rule 10).
- **E-2** Read `WasExecutingWhileDetected` and `Action` on AV detections. An AV *report* row is not
  a detection or a block. A behavior label ("data exfiltration", "web-service C2") is a heuristic.
  Cite it as "Defender flagged X", never as proof.
- **E-3** Check the target of a code-injection event. Attacker process → attacker process is loader
  plumbing. System processes into logon-script hosts are normal.
- **E-4** Cleanup is complete only when every chain artifact has a removal event (rule 11).
  "Remediation failed: file not found" repeated on the same file is not progress.
- **E-5** An offline single-device export can't show fleet or tenant-indicator activity, or anything
  after the export ends. Write "not seen in export (ends <time>)".
- **E-6** Don't IP-block CDN-fronted or shared-hosting domains. Block by domain, path or hash (rule 04).
- **E-7** Reimage rather than clean after SYSTEM, an in-memory payload, or many shell variants (rule 11).
- **E-8** Keep tooling attribution at a stated confidence. A public tool with many instances is a
  tool, not an actor. Split operator research into its own case once it grows (rule 08).

## Queries

`queries/` has `defender-*.kql` (advanced hunting, `Timestamp`, 30 days, Defender-only
tables and functions such as `AlertEvidence`, `FileProfile()`, `DeviceTvm*`) and `sentinel-*.kql`
(`TimeGenerated`, longer retention, `SecurityEvent`, `CommonSecurityLog`, `W3CIISLog`). State which
set covers which window. Run `defender-coverage.kql` first in any hunt. One query per run, no
blank lines inside a Defender query. Note that `has` matches whole terms and `contains` matches
substrings. Anchor short flag tests with a regex (a naive `-enc` test also matches `-Encoding`).
