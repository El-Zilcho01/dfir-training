# Containment is not eradication, and cleanup is not remediation

**Mechanism decides the fix.** Before recommending containment, name the mechanism and the layer
each action targets. Examples:
- Stolen session token → revoke sessions and refresh tokens, enforce token binding. A password
  reset alone does not invalidate an existing token.
- Phished password + one-time code relayed in real time → token revocation does nothing to stop
  the next login. The fix is phishing-resistant factors. Rotating the password is useless if the
  attacker was present *for* the rotation.
- On-disk implant → isolating the host stops C2 but removes nothing.
- Hybrid identity → disabling only the cloud copy of a directory-synced account is reverted by the
  next sync. Disable the on-prem object.

**Cleanup is complete only when every artifact has a removal event.** Build an artifact × status
table: every file, directory, runtime, script, installer, registry value, scheduled task, service
and WMI object in the chain, each marked removed (cite the event) or not removed. "The SOC
remediated it" is a claim to check, not a fact:
- A quarantined *launcher* is not a removed *implant* if the implant can recreate the launcher.
- Repeated remediation results of "file not found" mean the same file is being hit again, not that
  progress is being made.
- No delete or quarantine event means **no recorded removal**. Ask for a directory listing on
  the device.

**Remediation fixes the cause, not just the artifacts.** Shells removed but the vulnerable component
still installed means re-compromise is a matter of time. Compare the installed version against the
fixed version.

**Targeted removal only, after preservation.** Preserve first (the WMI repository, the webroot,
logs). Then remove the named objects only. A blanket command (e.g. removing *every* WMI
filter-to-consumer binding) also deletes legitimate system and management-agent subscriptions.
Treat any cleanup command written by a vendor or another AI tool with suspicion until you've read it.

**Recommend reimaging over cleaning** after SYSTEM-level compromise, an in-memory payload, or many
shell variants. Removing the known artifacts doesn't establish eradication.

**Check the blind layers before closing.** A closure that covers inbox rules, app consents, MFA
registrations and directory audit has covered the *noisy* layers. Also ask about:
- trusted-browser / remembered-device records at an external IdP (they can survive a password reset
  and token revocation)
- a one-time-code channel that delivers to the mailbox it protects (one mailbox compromise makes
  every later code self-servable)
- whether the actor held any role, privileged group or delegation to escalate into

**Ask "real incident or exercise?"** before escalating, if the organization runs drills.
