# Challenge every conclusion in both directions

**Rule.** Before a conclusion goes in a report, write the strongest alternative explanation and try
to break your own claim. Apply the same scrutiny to a *dismissal* ("benign", "not compromised",
"contained") as to a *confirmation*.

**Why.** First explanations in IR are usually the most familiar pattern, not the best-supported one.
A wrong "compromised" wastes the customer's response effort. A wrong "benign" is worse: nobody
re-reads a closed case, so the miss stays hidden until the attacker comes back.

**When.** At every point where you would write *confirmed*, *ruled out*, *root cause*, *benign*,
*false positive* or *contained*.

**How.**
1. State the leading hypothesis in one sentence, with the evidence that supports it.
2. Write at least one competing hypothesis that fits the same evidence.
3. Name the observation that would tell them apart, then go and get it. If you can't get it, the
   conclusion is *probable*, not *confirmed* (see `07-confidence-vocabulary.md`).
4. For a dismissal, ask: "If this *were* malicious, what would I expect to see, and did I look
   where that would show up?" A clean result from a place the evidence would never appear is not
   a clean result.
5. When you downgrade one link of an attack chain, say how the rest of the chain holds up without
   it. If it doesn't, that's evidence against the downgrade.

**Example (synthetic).** A sign-in from a new country right after an MFA prompt looks like
token theft. Competing hypothesis: the password and a one-time code were phished in real time
(credential relay), which leaves a different trace (a fresh interactive authentication, not a
replayed session). The deciding observation is whether the suspicious session began with its own
authentication event. The remediation differs: session-token revocation alone does not fix a relay.
