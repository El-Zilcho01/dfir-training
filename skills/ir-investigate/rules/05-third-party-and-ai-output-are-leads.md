# Third-party, vendor and AI output are leads, not findings

**Rule.** A threat-intel verdict, a security-rating report, a scanner record, a vendor advisory or
another AI model's analysis tells you where to look. Before it appears in a finding, re-derive the
claim yourself from primary data.

**Why.** These sources are wrong more often than they look:
- **Stale records.** Host lookups can return a self-consistent but out-of-date record (old service
  list, old reputation) with nothing marking it as stale. A host-level "last updated" date may
  belong to a different port than the one you care about.
- **Wrong attribution.** Rating platforms attach CVEs to products by name or banner. Most such
  claims fall apart when you check the actual version.
- **AI decoding errors.** Language models confidently mis-decode obfuscated scripts, encoded IPs
  and base64 layers, producing a fluent and wrong indicator.
- **Scores aren't verdicts.** Feature-contribution numbers in reputation models measure influence on
  the score, not severity. Read the feature's value, not just its weight.

- **Alert titles are hypotheses.** A vendor incident named "possible AiTM" or "illicit consent" is
  a guess by a detection rule. Confirm or refute each part of the title separately against primary
  data. A detection can mistake an attacker's sign-in client for an app the victim consented to.
- **A SOC's "inconclusive" is also just an opinion.** Decoding the payload yourself can overturn it
  in either direction.

**How.**
- Decode obfuscation yourself, layer by layer, and show the intermediate output. Check that a
  decoded IP or URL round-trips (e.g. a decimal-integer host: `a = N>>24 & 255`, … then re-encode
  and compare). When a handed-over decode turns out wrong, keep the wrong value in the IOC table as
  an **exclude** row so nobody later blocks or hunts it.
- Judge on behavior, not reputation. Novel C2 often has no intel hits at all. A clean
  reputation result for an address pulled out of a malicious payload is not a signal.
- For any host record, cite the per-service timestamp, and cross-check with a second query or source.
- A third-party sighting dated *before* a remediation is not evidence against the remediation.
- **Their node is not your node.** A public write-up's hash or IP belongs to *their* sample. Yours
  matches only once you've acquired and compared it. Same technique and filenames can still be a
  rebuild.
- **Don't link artifacts because they share a location** (a quarantine folder, an upload date, a
  submitter). Co-location is not a relationship.
- Match a CVE to the **product**, never the vendor name. Vendor-name collisions are the most
  common false match.
- Put the source's claim and your verification in separate columns of the IOC table.
