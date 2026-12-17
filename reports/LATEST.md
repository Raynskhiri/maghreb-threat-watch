# Maghreb Threat Watch | 2026-12-17

Lookalike and phishing domains targeting North African banks, telecoms, postal
services and government portals. Domains are defanged: `[.]` stands for a dot.

**2 new suspicious domains:** 🔴 **1 high**, 🟠 **1 medium**

Checked 71,300 domains and URLs.

## Sources

| Source | Status | Items | Time | Note |
|---|---|---:|---:|---|
| crt.sh | ok | 0 | 1066.8s | 12/67 queries failed (crt.sh is often overloaded) |
| openphish | ok | 300 | 0.0s |  |
| whoisds | ok | 70,000 | 2.5s | newly registered on 2026-12-16 |
| urlhaus | ok | 1,000 | 1.8s |  |

## Most targeted today

- La Poste Tunisienne: 1
- BTK Bank: 1

## 🔴 High

| Score | Domain | Brand | Why it was flagged | Seen in |
|---:|---|---|---|---|
| 70 | walletedinar[.]com[.]tn | La Poste Tunisienne (TN) | affix match on 'edinar' in 'walletedinar' (+45)<br>lure words ['wallet'] (+15)<br>country hint ['tn'] (+10) | whoisds |

## 🟠 Medium

| Score | Domain | Brand | Why it was flagged | Seen in |
|---:|---|---|---|---|
| 47 | btk88login[.]lol | BTK Bank (TN) | weak-affix match on 'btk' in 'btk88login' (+22)<br>lure words ['login'] (+15)<br>abused TLD .lol (+10) | whoisds |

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
