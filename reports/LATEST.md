# Maghreb Threat Watch | 2026-12-23

Lookalike and phishing domains targeting North African banks, telecoms, postal
services and government portals. Domains are defanged: `[.]` stands for a dot.

**2 new suspicious domains:** 🔴 **2 high**

Checked 71,300 domains and URLs.

## Sources

| Source | Status | Items | Time | Note |
|---|---|---:|---:|---|
| crt.sh | ok | 0 | 1070.0s | 14/67 queries failed (crt.sh is often overloaded) |
| openphish | ok | 300 | 0.0s |  |
| whoisds | ok | 70,000 | 2.4s | newly registered on 2026-12-22 |
| urlhaus | ok | 1,000 | 0.9s |  |

## Most targeted today

- BIAT: 1
- Attijariwafa bank: 1

## 🔴 High

| Score | Domain | Brand | Why it was flagged | Seen in |
|---:|---|---|---|---|
| 73 | 281a72[.]lol | BIAT (TN) | leet match on 'biat' in '281a72' (+48)<br>deceptive spelling (+15)<br>abused TLD .lol (+10) | whoisds |
| 70 | cbao-attijariwafa[.]com | Attijariwafa bank (MA) | exact match on 'attijariwafa' in 'attijariwafa' (+50)<br>embeds official domain attijariwafa.com (+20) | whoisds |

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
