# Keep evidence you analyzed separate from evidence you were handed

**Rule.** Every piece of evidence is either **analyzed** (you queried the source yourself) or
**supplied** (someone else gave you an extract, screenshot, summary or verdict). Label it, and never
present supplied evidence as your own analysis.

**Why.** Reports get trusted for depth they don't have. If a reader thinks you analyzed a system's
logs, they'll assume its blind spots were checked. Supplied evidence is often filtered,
summarized or pulled for a different window, so its gaps are unknown to you.

## The federated / third-party IdP case

When a Microsoft 365 tenant is federated to an external identity provider (another SSO
platform, AD FS, a vendor password-reset or MFA portal), **the actual authentication decision
happens at that provider.** Entra ID only receives the result: claims such as
"MFA requirement satisfied by claim in the token", single-factor sign-ins that are normal for
federation, and no detail of *how* the user proved their identity.

From Entra alone you therefore **cannot tell** a typed password from a relayed one-time code,
a self-service password reset, or a remembered device.

1. Say so in the finding: *"Authentication happened at the external IdP. The Entra-side evidence
   is consistent with X, but can't confirm how the user authenticated."*
2. Ask the IdP's owner for logs covering the affected account in the **exact window**: sign-ins,
   MFA / one-time-code events, password resets, enrollment changes, remembered-device or trusted-
   browser records.
3. Treat what comes back as **corroboration supplied by them**. Record who provided it, when,
   and what window and fields it covered. Use it to confirm or rule out your hypothesis, and cite
   it as theirs.
4. If it never arrives, the root cause stays **probable**.

Don't claim to have analyzed a system you've only received excerpts from.
