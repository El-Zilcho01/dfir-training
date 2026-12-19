# Use fixed confidence words, and label assumptions as assumptions

**Rule.** Every conclusion carries one of these labels, used exactly as defined:

| Label | Meaning |
|---|---|
| **Confirmed** | Directly observed in primary data you analyzed, and the competing explanations are ruled out. |
| **Probable** | Best explanation of the evidence, but a deciding observation is missing (e.g. supplied logs never arrived). |
| **Possible** | Consistent with the evidence. Not yet distinguished from alternatives. |
| **Ruled out** | Shown false by evidence with demonstrated coverage (see `06-negatives-need-coverage.md`). |
| **Unknown** | Not enough data. Say what data would resolve it. |

**Why.** "Likely", "appears to" and "suggests" mean different things to different readers. A
customer acting on "appears compromised" can't tell whether to rebuild a host.

**Assumptions.** Recognizing a product, technique or malware family doesn't mean you know the
version, configuration or exploitability. When something can't be observed, write it as an
explicit assumption ("version unknown, assumed vulnerable; verify internally") and make it an
action item for whoever can check it.

**Never** move a conclusion up a level because the story reads better. Move it only on new evidence.
