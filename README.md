# Claude Code DFIR & training skills

Personal Claude Code agents and skills for digital forensics / incident response (DFIR),
log triage, and SOC-analyst practice. Offline analysis only — nothing here touches a live target.

- `agents/` — subagent definitions
  - `log-analysis` — SIEM/log triage: auth, firewall, proxy, EDR and Windows event logs, timelines, Tier-1 triage notes
  - `malware-forensics` — static-only malware triage and basic forensics (IOC extraction, incident timelines)
  - `soc-tutor` — quizzes, flashcards, mock SOC-analyst interviews, weak-area tracking
- `skills/` — investigation playbooks the agents load
  - `ir-investigate` — end-to-end IR / alert triage / hunt workflow, judgment rules, report templates
  - `ir-identity-m365` — Microsoft 365 / Entra ID identity incidents (KQL for Sentinel + Defender XDR)
  - `ir-endpoint-defender` — Windows endpoint incidents with Defender for Endpoint (KQL)

Copy into `~/.claude/` (agents → `agents/`, skills → `skills/`).

Pairs with [soc-workflow](https://github.com/El-Zilcho01/soc-workflow) (engagement
workflow: blue/red/purple team, detection engineering). Some agents here hand off to agents in that
repo (`blue-team`, `red-team`, `detection-engineering`) when work moves onto a live, authorized engagement.

Engagement-specific data has been removed. For authorized security work and training only.
