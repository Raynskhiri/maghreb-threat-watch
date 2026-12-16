# Maghreb Threat Watch | 2026-12-16

Lookalike and phishing domains targeting North African banks, telecoms, postal
services and government portals. Domains are defanged: `[.]` stands for a dot.

**No new suspicious domains today.**

Checked 71,300 domains and URLs.

## Sources

| Source | Status | Items | Time | Note |
|---|---|---:|---:|---|
| crt.sh | ok | 0 | 1504.0s | time budget: 66/67 keywords searched, the rest rotate in tomorrow; 24/66 queries failed (crt.sh is often overloaded) |
| openphish | ok | 300 | 0.0s |  |
| whoisds | ok | 70,000 | 3.1s | newly registered on 2026-12-15 |
| urlhaus | ok | 1,000 | 1.6s |  |

## Hunt for these in your environment

Ready-made queries covering the last 30 days of medium and high findings:

- Cortex XDR / XSIAM (XQL): [`hunts/latest.xql`](../hunts/latest.xql)
- Splunk (CIM Network_Resolution): [`hunts/latest.spl`](../hunts/latest.spl)
- Plain blocklist: [`feeds/domains.txt`](../feeds/domains.txt)

---

Generated automatically from public sources only. Nothing here was visited, scanned
or probed. A flagged domain is a lead, not a verdict: verify before blocking.
Report confirmed phishing to the brand owner and to the national CERT
(tunCERT at ANCS in Tunisia, maCERT at DGSSI in Morocco).
