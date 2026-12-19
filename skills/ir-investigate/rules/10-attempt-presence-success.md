# An attempt is not a success, and presence is not execution

**Rule.** Keep these claims apart. Each needs its own evidence:

| Claim | Not enough | Enough |
|---|---|---|
| A payload was **downloaded** | a command line containing a URL | a connection to that host **and** a file-created event for the payload |
| A persistence mechanism **ran** | the object/task/key exists | an execution trace in the right context (the host process spawning, a logon by the creator's account, the child process it launches) |
| A web shell **executed commands** | the file is on disk | web worker → child process, or (log-only) identical response sizes for the same marker across parameters |
| Privilege **escalated** | an escalation tool was run, or "AV quarantined the tool" | a process running at the higher integrity level / token |
| A spray or lateral move **succeeded** | failed logons on the *source* host | success events on the **target** (domain controller, IdP, SSH server, database) |
| Data was **exfiltrated** | it was accessed, staged or readable | a transfer you can see and size, route by route |
| Defender **detected/blocked** it | an AV "report" row, or a behavior label | an alert record or a remediation/quarantine action, with its action field read |

**Why.** Each left column has caused a wrong severity in a real case, in both directions. An
attacker whose tool was quarantined switched technique and got SYSTEM anyway. A command line with a
download URL never connected, so a "compromised" verdict was really "contained".

**Grade outcomes on a scale,** not as compromised/clean: *blocked before execution* ·
*user executed, payload contained* · *executed with persistence* · *hands-on-keyboard*. The grade
sets the response (credential hygiene only vs reimage vs full scoping).

**Exfiltration: bound it route by route.** List every route (command output returned over the
shell, direct file GETs, staged-then-fetched files, tunnels, outbound internet). Mark each as
occurred / failed / unknown, with volume and evidence. A status may move from *unconfirmed* to
*confirmed negative* as evidence arrives. Write down what moved it.

**Downgrade when you can read the content.** If the "stolen config secrets" turn out to contain no
credentials once recovered, say so and shrink the rotation list. Don't rotate on assumption when the
file itself is available.

**"Accessed" is not "read".** A mailbox-access audit event without item detail means the contents
were exposed, not which items were read. Don't name specific items.
