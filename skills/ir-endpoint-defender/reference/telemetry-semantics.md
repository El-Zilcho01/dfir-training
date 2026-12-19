# Defender for Endpoint telemetry that is commonly misread

## Processes
- **Two process roles per row.** For process-creation rows, `FileName`/`ProcessCommandLine` is the
  *created* process and `InitiatingProcess*` is its parent (the actor). For network, file and
  registry rows the actor is the `InitiatingProcess*`. In timeline exports the columns read
  "Process Command Line" vs "Initiating Process …".
- **Rebuild trees on PID + creation time.** PIDs are reused. Chain the child's
  `InitiatingProcessId` + `InitiatingProcessCreationTime` to the parent's `ProcessId` + creation time.
- **Integrity level is privilege ground truth** (`ProcessIntegrityLevel`). Escalation is
  confirmed when a process in the attacker's lineage runs at System, not when a tool was launched.
- **Obfuscation is recorded as typed.** Carets, `%var:~i,1%` indexing and trailing pads appear
  verbatim. Hunts need both the raw obfuscated form and the decoded binary name.

## User execution
- `RegistryValueSet` under `HKCU\…\Explorer\RunMRU` holds the command typed or pasted into Run
  (with a trailing `\1`).
- A clipboard-read event by `explorer.exe` just before launch shows the paste.
- AMSI-related rows carry script content in `AdditionalFields`. That's how you recover a dropper body
  without the file.

## Detection and response
- `AntivirusDetection` vs `AntivirusReport`: a *report* on a binary is "seen", not blocked. Reports fire
  routinely on benign signed binaries, often in pairs (scanner host + target). On a detection, read
  `WasExecutingWhileDetected` (false = caught before running) and `Action`.
- Behavior labels (exfiltration, web-service C2, non-standard port, ingress tool transfer) are
  detector heuristics. Alerts may fire with action 0 / no block. An alert is not a prevention.
- Response rows: isolation, remediation (an HResult meaning "file not found" = it was already gone),
  and custom-indicator detections (a tenant custom IOC block).
- `ConnectionFailed` right after isolation is the isolation, not the C2 going down.
- `UncommonFileDrop` and similar labels are behavior tags, not blocks.

## Network
- `RemoteUrl` is usually empty for HTTPS. Hostnames live in `AdditionalFields` of
  `*ConnectionInspected` rows and in `DnsQueryResponse` rows in `DeviceEvents`.
- Over HTTPS there are no URIs, and inbound accepts are deduplicated. For web-shell attacker IPs, use
  web-server, WAF or balancer logs.
- Cached browser assets produce no new connection. Missing expected rows don't prove a page didn't load.
- Cloud-fronted hosts share IPs. File-origin/referrer fields are often blank in timeline exports.

## Files
- SHA256 is often blank. Also match SHA1/MD5 and initiating-process hashes.
- File writes are sampled. Some profile/config edits may be absent.
- No `FileDeleted` / quarantine row means no **recorded** removal. Confirm on the device.

## WMI persistence
- A permanent subscription = `__EventFilter` (WQL) + consumer (`ActiveScriptEventConsumer` /
  `CommandLineEventConsumer`) + `__FilterToConsumerBinding` in `root\subscription`. Cadence lives
  in `__IntervalTimerInstruction` / `__AbsoluteTimerInstruction`.
- `DeviceEvents` `ActionType == "WmiBindEventFilterToConsumer"` records binding creation. Details are in
  `AdditionalFields` (needs `parse_json`); the keys are undocumented, so check them once per tenant.
- ActiveScript consumers run in `scrcons.exe`, CommandLine consumers under `WmiPrvSE.exe`.
- `CreatorSID` is a byte array in the object. Decode it, then resolve with the host's security
  log or `IdentityInfo.OnPremSid`.
- WMI-Activity/Operational **5861** records consumer registration. PowerShell **4104** is needed to see
  what a script payload did.
- Legitimate default and management-agent bindings exist. Baseline before hunting.

## Logons and lateral movement
- `DeviceLogonEvents` failures on the source host only show the source tried. Outcomes are on the target.
- Kerberoasting shows as service tickets issued to the compromised machine for user accounts
  with SPNs, and as 4769 bursts on the domain controller.
- The security event log can be rolled by high-volume filtering-platform audit events (5152/5156),
  leaving nothing for the incident window.
- Alert timestamps trail the real cutoff. Use NIC events and the last inbound request.

## Retention and access
- Advanced hunting keeps 30 days (`Timestamp`). Sentinel keeps workspace retention (`TimeGenerated`).
- Defender-only: `AlertEvidence`/`AlertInfo`, `FileProfile()` (global prevalence, signer),
  `DeviceTvm*`. TVM inventory is a snapshot with no timestamp and generally isn't in Sentinel.
- Portal exports render in the viewer's local time zone. Prove it with a probe.
- Timeline exports often contain plaintext credentials (encoded PowerShell, `net use`). Need-to-know.
