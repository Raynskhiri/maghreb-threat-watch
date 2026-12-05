# Maghreb Threat Watch | 2026-12-05

Lookalike and phishing domains targeting North African banks, telecoms, postal
services and government portals. Domains are defanged: `[.]` stands for a dot.

**2 new suspicious domains:** 🟠 **1 medium**, 🟡 **1 low**

Checked 71,300 domains and URLs.

## Sources

| Source | Status | Items | Time | Note |
|---|---|---:|---:|---|
| crt.sh | ok | 0 | 1503.3s | time budget: 60/67 keywords searched, the rest rotate in tomorrow; 18/60 queries failed (crt.sh is often overloaded) |
| openphish | ok | 300 | 0.1s |  |
| whoisds | ok | 70,000 | 2.4s | newly registered on 2026-12-04 |
| urlhaus | ok | 1,000 | 1.4s |  |

## Most targeted today

- Maroc Telecom: 2

## 🟠 Medium

| Score | Domain | Brand | Why it was flagged | Seen in |
|---:|---|---|---|---|
| 50 | payment-iam[.]click | Maroc Telecom (MA) | weak match on 'iam' in 'iam' (+25)<br>lure words ['payment'] (+15)<br>abused TLD .click (+10) | whoisds |

<details>
<summary>🟡 Low confidence (1): weak signals worth a glance</summary>

| Score | Domain | Brand | Why it was flagged | Seen in |
|---:|---|---|---|---|
| 37 | iammyhelp[.]com | Maroc Telecom (MA) | weak-affix match on 'iam' in 'iammyhelp' (+22)<br>lure words ['help'] (+15) | whoisds |

</details>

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
