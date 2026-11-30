# Maghreb Threat Watch | 2026-11-30

Lookalike and phishing domains targeting North African banks, telecoms, postal
services and government portals. Domains are defanged: `[.]` stands for a dot.

**No new suspicious domains today.**

Checked 71,300 domains and URLs.

## Sources

| Source | Status | Items | Time | Note |
|---|---|---:|---:|---|
| crt.sh | error | 0 | 1545.3s | time budget: 12/67 keywords searched, the rest rotate in tomorrow; 12/12 queries failed (crt.sh is often overloaded) |
| openphish | ok | 300 | 0.0s |  |
| whoisds | ok | 70,000 | 2.1s | newly registered on 2026-11-29 |
| urlhaus | ok | 1,000 | 1.5s |  |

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
