# Mist Wired Assurance Health Watchdog

5-signal Wired Assurance organization health scoring tool for Juniper Mist using the Mist REST API (`https://api.*.mist.com/api/v1`).

> **Note:** This repository contains no customer data, org IDs, or API tokens.

## Repository Contents

- `health_watchdog.py` — 5-signal wired health scorer, interactive HTML dashboard generator, and per-org handoff builder.
- `drift_detector.py` — Config drift detector comparing CLI vs NETCONF `SW_CONFIGURED` commits on Mist-managed switches.
- `watchdog_daily.py` — Multi-cloud scheduled runner (`collect -> render -> summarize -> email`).
- `email_report.py` — HTML email summary formatter.
- `SETUP.md` — GitHub Actions setup guide.

## 5-Signal Wired Health Model

| Signal | Weight | Description |
|---|---:|---|
| **Wired SLEs** | 20% | 7-day per-site wired SLEs (`switch-health-v2`, `switch-throughput`, `switch-stc-v4`, `switch-bandwidth-v2`) with classifier drill-down |
| **Switch Events** | 50% | Severity-weighted switch event scoring with core/distribution role weighting and per-port flap capping |
| **Marvis Actions** | 10% | Open wired (`switch` + `layer_1`) Marvis Actions |
| **Best Practice Audit** | 10% | Template BPDU guard, storm control, protect-RE, Junos firmware currency (`>= 23.4R2-S4`), VC vMAC, and VC preprovisioning |
| **Config Drift** | 10% | 7-day CLI vs NETCONF commits on Mist-managed switches |
| **Silence / Engagement** | — | 30-day support tickets + enabled webhooks to flag silently suffering orgs |

## Quick Start

```bash
pip install -r requirements.txt
export MIST_TOKEN="<your-mist-api-token>"
python3 health_watchdog.py --org-id <ORG_UUID> --cloud global01
```
