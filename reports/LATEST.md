# Maghreb Threat Watch | 2027-01-02

Lookalike and phishing domains targeting North African banks, telecoms, postal
services and government portals. Domains are defanged: `[.]` stands for a dot.

**1 new suspicious domain:** 🔴 **1 high**

Checked 71,236 domains and URLs.

## Sources

| Source | Status | Items | Time | Note |
|---|---|---:|---:|---|
| crt.sh | ok | 0 | 917.1s | 12/67 queries failed (crt.sh is often overloaded) |
| openphish | ok | 236 | 0.0s |  |
| whoisds | ok | 70,000 | 2.5s | newly registered on 2027-01-01 |
| urlhaus | ok | 1,000 | 1.7s |  |

## Most targeted today

- BIAT: 1

## 🔴 High

| Score | Domain | Brand | Why it was flagged | Seen in |
|---:|---|---|---|---|
| 73 | 814712[.]cfd | BIAT (TN) | leet match on 'biat' in '814712' (+48)<br>deceptive spelling (+15)<br>abused TLD .cfd (+10) | whoisds |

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
