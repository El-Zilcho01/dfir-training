# Identity log fields that are commonly misread

| Field / value | Naive reading | Correct reading |
|---|---|---|
| `AuthenticationRequirement = singleFactorAuthentication` in a federated tenant | MFA absent or bypassed | Entra only sees the IdP's assertion. Every federated login looks like this. |
| Auth details "Previously satisfied" / "requirement satisfied by claim in the token" | token replay | One of three things: federated assertion, persistent SSO session, or replay. Decide with the Session-ID test + IdP corroboration. |
| `Incoming token type = SAML` | — | Downstream federated assertion. Expect one seconds after an IdP authentication. |
| `Incoming token type = None`, protocol `none` | "fresh credential, not replay" | Over-read. Not conclusive either way. |
| Token protection "unbound" | a finding | Normal unless token protection is enforced. It's what *enables* replay, not evidence of it. |
| `Authentication method detail = Password Hash Sync` | — | Cloud auth. Entra is authoritative and there's no IdP log to ask for. |
| `SessionId` | — | Decides replay. Same ID from two providers/countries, or home + proxy = replay. Same ID across one VPN pool = exit rotation. |
| `50126` | — | Wrong password. Stopped at the first factor. |
| `50053` | — | Smart lockout or IP-reputation block. Both are controls working. |
| `50034` | — | User doesn't exist. Its *absence* across a large spray means a valid user list. |
| `50074 50076 50079 50158 500121`, `53003`, `50131` | "Failure" | Password correct, stopped by MFA or Conditional Access. The credential is burned. |
| `50079` with no completed MFA event | MFA verified | MFA is enforced but you don't know the registered factor. Logs only show factors that were *used*. Read registered methods from the directory. |
| `50012` during a federated handoff | attacker password failing | Handoff noise. |
| `50140` | — | "Keep me signed in" interrupt. Often seen at the start of a token presented from a new origin. |
| `50173` cluster from the user's own IP | — | Grant expired, revoked or password changed. Lockout churn or a reset already done. Confirm in the audit log. |
| `90094` (admin consent required) with CA status success | Conditional Access blocked it | The consent framework blocked it and no token was issued. Still counts as intent. |
| An app with zero sign-in rows tenant-wide | — | It never received a token. A blocked consent is confirmed inert. |
| High-volume "→ Microsoft Graph" from the user's own account-settings portal pages | Graph abuse | First-party portal pages acting on the user's own account. A recon signal, not general Graph access. |
| Mailbox-access / attachment-access audit rows with a client IP in the mail provider's backend range | attacker IP | The provider's backend recorded the access. Find the actor by session correlation. |
| Mailbox-access audit without item detail | read / exfiltrated | Accessed. Item-level reads are unrecoverable. |
| Password change written by the directory sync agent | admin reset | Originated on-prem. Check the domain controller: 4723 = user changed their own, 4724 = reset by another account. |
| IdP shows "last password change" recent and "last reset" never | reset | Expiry-forced change, which requires the current password. Can be relayed through an AiTM page. |
| Device ID empty, not compliant, not managed, CA success | — | Conditional Access admits unmanaged browsers. A control gap, not attribution. |
| Teams app installed from the store, backed by an Entra app | benign | Can be the delivery step of a consent-persistence attempt. Look for a matching consent / service-principal event. |
| Inbox rule with a blank or punctuation-only name + delete + stop processing | — | Concealment. The rule's *conditions* show what the actor wanted hidden. |
| Defender `EntraIdSignInEvents` (formerly `AADSignInEventsBeta`) | — | Needs P2 and may not be provisioned. No ISP/ASN column. Risk is aggregated only. |
| `CloudAppEvents` web-mail rows | — | Account object ID is often blank. Pivot on the UPN in `RawEventData`. Has `ISP` and `IsAnonymousProxy`, which the audit log lacks. |
| ActionType / OperationName strings | exact match | May have a trailing period. Use `has`/`has_any`, and check spellings with `distinct`. |
