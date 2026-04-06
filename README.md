# n8n SOAR Pipeline

A full Security Orchestration, Automation & Response (SOAR) platform built on [n8n](https://n8n.io). Ingests Splunk alerts via webhook, routes them by threat category, enriches IOCs with VirusTotal, generates AI-powered attacker narratives with Claude, notifies analysts via Slack, and auto-contains critical incidents — all in under 60 seconds.

![Workflow Architecture](workflow_architecture.png)

---

## Features

- **Automated triage** — Splunk fires a webhook, an incident ID is generated and validated in seconds
- **5 threat category playbooks** — Authentication, Lateral Movement, Privilege Escalation, Persistence, Cloud (AWS + Azure)
- **IOC enrichment** — VirusTotal IP/hash lookups on every alert
- **AI threat narratives** — Claude (claude-sonnet-4-6) writes a 4-sentence attacker story, confidence rating, and 3 Splunk hunt queries
- **Slack notifications** — Formatted alert cards routed to the right channel by severity
- **Auto-containment** — Critical alerts trigger immediate containment actions; lower severity routes to an analyst approval queue
- **23 Splunk detection rules** covered across on-prem and cloud environments

---

## Architecture

```
Splunk Alert
     │
     ▼
IR-Intake  ──── validates, stamps incident ID, routes by rule_category
     │
     ├──► IR-Authentication
     ├──► IR-LateralMovement
     ├──► IR-PrivilegeEscalation
     ├──► IR-Persistence
     └──► IR-Cloud  (AWS + Azure)
               │
               ▼  (each playbook calls these shared services)
     ┌─────────────────────────────────────────┐
     │  SVC-VirusTotalLookup                   │
     │  SVC-ClaudeEnrichment                   │
     │  SVC-SlackNotify                         │
     │  SVC-ContainmentQueue                   │
     └─────────────────────────────────────────┘
```

### Workflow Reference

| File | Type | Description |
|------|------|-------------|
| `IR-Intake.json` | Playbook | Webhook receiver — validates payload, generates incident ID, routes by category |
| `IR-Authentication.json` | Playbook | Brute force, failed logins, account lockouts |
| `IR-LateralMovement.json` | Playbook | PsExec, pass-the-hash, admin share abuse |
| `IR-PrivilegeEscalation.json` | Playbook | Mimikatz, service-based privesc, unauthorized admin accounts |
| `IR-Persistence.json` | Playbook | Scheduled tasks, registry run keys, rogue services |
| `IR-Cloud.json` | Playbook | AWS CloudTrail + Azure activity log detections |
| `SVC-VirusTotalLookup.json` | Service | IOC enrichment via VirusTotal API |
| `SVC-ClaudeEnrichment.json` | Service | AI attacker narrative + hunt queries via Claude API |
| `SVC-SlackNotify.json` | Service | Formats and sends Slack alert cards |
| `SVC-ContainmentQueue.json` | Service | Auto-executes containment for Critical; queues approval for lower severity |

---

## Detection Coverage

| Category | Rules |
|----------|-------|
| Authentication | Brute force, multiple failed logins, account lockout spike |
| Lateral Movement | PsExec, pass-the-hash, admin share access |
| Privilege Escalation | Mimikatz, service creation privesc, unauthorized admin account |
| Persistence | Scheduled task creation, registry run key, new service installation |
| AWS Cloud | Root account usage, access key new geolocation, IAM policy privesc, role assumption chaining, EC2 cryptomining, S3 bucket made public, S3 high-volume GetObject |
| Azure Cloud | Impossible travel, privileged role assignment, blob storage anomalous download, VM extension RCE backdoor |

---

## Prerequisites

| Requirement | Notes |
|-------------|-------|
| [n8n](https://n8n.io) | Self-hosted (Docker recommended) or n8n Cloud |
| Splunk | Existing instance with HEC token + REST API token |
| VirusTotal API key | Free tier works — virustotal.com |
| Anthropic API key | console.anthropic.com |
| AbuseIPDB API key | abuseipdb.com |
| Slack Bot | `chat:write` + `chat:write.public` scopes |
| EDR API token | CrowdStrike / SentinelOne / Defender |
| Firewall API token | NGFW management console |
| PagerDuty API key | For critical escalation paging |
| HIBP API key | haveibeenpwned.com (paid API) |

---

## Quick Start

### 1. Run n8n

```bash
docker run -it --rm \
  --name n8n \
  -p 5678:5678 \
  -v ~/.n8n:/home/node/.n8n \
  n8nio/n8n
```

Access at `http://localhost:5678`.

### 2. Create Slack Channels

Create these channels before importing workflows:

| Channel | Purpose |
|---------|---------|
| `#security-critical` | Critical severity alerts |
| `#security-alerts` | High + medium severity alerts |
| `#aws-security` | AWS cloud alerts |
| `#azure-security` | Azure cloud alerts |
| `#security-automation-errors` | Workflow failures |

### 3. Add Credentials in n8n

Go to **Settings → Credentials → New** and create each credential. See [INSTALL.md](INSTALL.md) for the full list with header names and types.

### 4. Replace Placeholders

Search every `.json` file and replace these strings with your actual values:

| Placeholder | Replace With |
|-------------|-------------|
| `YOUR-SPLUNK` | e.g. `splunk.corp.com` |
| `YOUR-EDR-API` | Your EDR API hostname |
| `YOUR-FIREWALL-API` | Your NGFW management API hostname |
| `YOUR-AD-API` | Your AD REST API hostname |
| `YOUR-ASSET-DB` | Your CMDB hostname |
| `YOUR-ITSM` | Your ServiceNow/Jira hostname |
| `YOUR_PAGERDUTY_SERVICE_ID` | Your PagerDuty service ID |
| `SOC_ONCALL_ID` | Slack user group ID for on-call SOC |
| `SOC_LEAD_ID` | Slack user group ID for SOC lead |
| `SOC_TEAM_ID` | Slack user group ID for SOC team |

You can use the included helper script to patch all files at once:

```bash
python patch_workflows.py
```

### 5. Import Workflows (order matters)

In n8n go to **Workflows → Import from File**. Import in this order — sub-workflows must exist before the playbooks that call them:

1. `SVC-VirusTotalLookup.json`
2. `SVC-ClaudeEnrichment.json`
3. `SVC-SlackNotify.json`
4. `SVC-ContainmentQueue.json`
5. `IR-Intake.json`
6. `IR-Authentication.json`
7. `IR-LateralMovement.json`
8. `IR-PrivilegeEscalation.json`
9. `IR-Persistence.json`
10. `IR-Cloud.json`

After each import, assign credentials to any nodes that require them, then **activate** the workflow.

### 6. Configure Splunk Webhooks

For each detection rule in Splunk: **Edit Alert → Add Actions → Webhook**

- **URL:** `https://your-n8n-instance/webhook/splunk-alert`
- See [SPLUNK_ALERT_CONFIGS.md](SPLUNK_ALERT_CONFIGS.md) for the exact JSON payload for all 23 rules.

---

## Testing

Fire a synthetic alert from Splunk (no real data required):

```spl
| makeresults
| eval rule_id="brute_force_detection", rule_category="authentication", severity="high",
       risk_score=72, src_ip="185.220.101.47", count=47, unique_accounts=1,
       attack_type="brute force", total_attempts=47, attempts_per_account=47,
       attack_duration="14 minutes"
| sendalert webhook param.url="https://your-n8n/webhook/splunk-alert"
```

**Verify:**
- [ ] n8n returns `202` to Splunk within 2 seconds
- [ ] Slack message appears in `#security-alerts` within 60 seconds
- [ ] Claude narrative contains the actual IOC values (not placeholder text)
- [ ] VirusTotal section shows a real score for `185.220.101.47`
- [ ] High severity shows containment buttons with countdown
- [ ] `index=security_automation` in Splunk receives the incident log

---

## Tuning

After 30 days, run this in Splunk to identify noisy rules:

```spl
index=security_automation sourcetype="n8n:soar:incident"
| stats count as total_alerts,
         avg(time_to_acknowledge) as avg_ack_sec,
         sum(auto_contained) as auto_contained,
         sum(false_positive_confirmed) as false_positives
  by rule_id
| eval fp_rate=round(false_positives/total_alerts*100, 1)
| sort -fp_rate
```

Any rule with `fp_rate > 30%` should have auto-execution disabled and replaced with a manual approval gate.

---

## Documentation

| File | Contents |
|------|----------|
| [INSTALL.md](INSTALL.md) | Step-by-step build guide from scratch |
| [SETUP.md](SETUP.md) | Quick reference for credentials and placeholders |
| [SPLUNK_ALERT_CONFIGS.md](SPLUNK_ALERT_CONFIGS.md) | Webhook JSON payload for all 23 Splunk detection rules |

---

## Tech Stack

- **n8n** — workflow automation engine
- **Splunk** — SIEM and alert source
- **VirusTotal API** — IOC enrichment
- **Claude API (Anthropic)** — AI threat narrative generation
- **AbuseIPDB** — IP reputation
- **Slack** — analyst notifications
- **PagerDuty** — critical escalation paging
- **CrowdStrike / SentinelOne / Defender** — EDR containment actions
- **Microsoft Graph / AWS SDK** — cloud containment actions
