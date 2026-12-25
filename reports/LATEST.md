# Maghreb Threat Watch | 2026-12-25

Lookalike and phishing domains targeting North African banks, telecoms, postal
services and government portals. Domains are defanged: `[.]` stands for a dot.

**1 new suspicious domain:** 🟠 **1 medium**

Checked 71,297 domains and URLs.

## Sources

| Source | Status | Items | Time | Note |
|---|---|---:|---:|---|
| crt.sh | ok | 0 | 1178.2s | 23/67 queries failed (crt.sh is often overloaded) |
| openphish | ok | 297 | 0.0s |  |
| whoisds | ok | 70,000 | 2.2s | newly registered on 2026-12-24 |
| urlhaus | ok | 1,000 | 0.9s |  |

## Most targeted today

- CPA (Credit Populaire d'Algerie): 1

## 🟠 Medium

| Score | Domain | Brand | Why it was flagged | Seen in |
|---:|---|---|---|---|
| 48 | cabank[.]xyz | CPA (Credit Populaire d'Algerie) (DZ) | typo match on 'cpabank' in 'cabank' (+38)<br>abused TLD .xyz (+10) | whoisds |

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
