# Verify who owns an indicator before you attribute anything to it

**Rule.** Before an IP, range, domain or ASN is used to classify accounts or hosts as compromised,
establish what it is: dedicated attacker infrastructure, a shared or consumer VPN, a proxy or
residential-proxy network, a cloud provider, or the organization's own egress.

**Why.** Attribution doesn't carry across a /24 or an ASN. Two bad IPs in a consumer-VPN range
say nothing about the other addresses in it, which thousands of ordinary users share. Treating
membership as guilt over-classifies victims, wastes response hours and erodes trust in the report.

**When.** Before the first time an indicator is used to scope victims, and again whenever it's
reused in a new case. An old tag from a previous case is something to check again, not a fact.

**How.**
1. Look up WHOIS / RDAP and the ASN owner. Note the organization, not only the country.
2. Check IP-intelligence privacy flags (VPN, proxy, hosting, anonymizer) and whether
   internet-wide scanner data marks it as mass-scanning or a known benign service. Note that
   "not observed" from an intel source means absence of data, not a clean bill of health.
3. Check prevalence in the tenant: how many unrelated users sign in from it, over how long?
   Widely used = probably shared infrastructure. One or two targeted accounts = interesting.
4. Base confidence on **what each account did** (new inbox rules, mailbox access patterns,
   consent grants, MFA method changes, recon via Graph), not on shared-IP membership plus timing.
5. Geolocation is a hint, not evidence. VPN and proxy exits are routinely mis-located.

**Blocking recommendations follow from ownership:**
- **Never block by ASN.** Check first whether the ASN also carries legitimate successful sign-ins.
  A hand-built "bad ASN" list routinely sweeps in major residential ISPs, and sometimes the
  investigator's own VPN egress.
- Build "attacker source" sets from the attack data itself (e.g. IPs with ≥3 failures against ≥2
  users), not from a sample someone eyeballed.
- For CDN-fronted, shared-hosting or cloud-storage infrastructure, block the **domain, path or hash**,
  not the IP. Shared IPs host unrelated sites.
- A consumer-VPN or residential-proxy range is **monitor-only**, or blocked at most for
  sensitive flows (credential changes), never tenant-wide.

**Exclude yourself.** Your own scanner, testing traffic, VPN egress and responders' logons appear in
incident data. Identify them with evidence before calling anything attacker or benign. When an
internal admin shows up in the attack window, mark it "verify with the person", not either way.

**A matching technique is not the same operator.** Matching a published campaign's playbook with no
shared infrastructure, apps or user agents supports "same commodity playbook", not "same actor".
Write family references as "consistent with public reporting on <family>", never as a conclusion.

Passive lookups only. Don't connect to suspected attacker infrastructure (no browsing, scanning or
fetching payloads) unless the engagement explicitly authorizes it.
