# n8n SOAR Pipeline

A Security Orchestration, Automation & Response (SOAR) pipeline built on [n8n](https://n8n.io). It takes Splunk alerts from a webhook, routes them by threat category, enriches them (VirusTotal, AbuseIPDB, Splunk context), asks Claude for a short attacker narrative, posts the alert to Slack, and plans or runs containment.

Auto-containment is **off by default**: actions are planned and shown in Slack as a dry run until you turn it on.

---

## How it works

```
Splunk Alert
     │
     ▼
IR-Intake  ──── validates, normalizes fields, stamps incident ID, routes by category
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
     │  SVC-ContainmentQueue                   │
     │  SVC-SlackNotify                        │
     └─────────────────────────────────────────┘
```

| File | Description |
|------|-------------|
| `IR-Intake.json` | Webhook receiver. Bad payloads are reported to `#security-automation-errors` |
| `IR-Authentication.json` | Brute force, failed logins, account lockouts |
| `IR-LateralMovement.json` | PsExec, pass-the-hash, admin share abuse |
| `IR-PrivilegeEscalation.json` | Mimikatz, service-based privesc, unauthorized admin accounts |
| `IR-Persistence.json` | Scheduled tasks, registry run keys, new services |
| `IR-Cloud.json` | AWS CloudTrail and Azure detections |
| `SVC-VirusTotalLookup.json` | IP, hash and domain lookups. Skips private IPs and missing values |
| `SVC-ClaudeEnrichment.json` | Attacker narrative, confidence and 3 hunt queries from Claude |
| `SVC-ContainmentQueue.json` | Guardrails and containment API calls. Reports the result of each action |
| `SVC-SlackNotify.json` | Formats and sends the Slack alert |

Each playbook also logs the incident to Splunk (`index=security_automation`). Later alerts search that index to find earlier incidents on the same host.

## Detection coverage

The pipeline handles the 23 rules in my [detection-rules](https://github.com/BryanJ417/detection-rules) repo. `rule_id` is the rule's file name without `.spl`.

| Category | Rules |
|----------|-------|
| Authentication | `brute_force_detection`, `multiple_failed_logins`, `account_lockout_spike` |
| Lateral Movement | `psexec_execution`, `pass_the_hash`, `admin_share_access` |
| Privilege Escalation | `mimikatz_usage`, `service_creation_privesc`, `unauthorized_admin_account` |
| Persistence | `scheduled_task_creation`, `registry_run_key`, `new_service_installation` |
| AWS | `root_account_usage`, `access_key_new_geolocation`, `iam_policy_privilege_escalation`, `role_assumption_chaining`, `ec2_cryptomining_instance_launch`, `s3_bucket_made_public`, `s3_high_volume_getobject` |
| Azure | `entra_id_impossible_travel`, `privileged_role_assignment`, `blob_storage_anomalous_download`, `vm_extension_rce_backdoor` |

---

## Containment

| Severity | What happens |
|----------|--------------|
| Critical | Actions run automatically if auto-containment is on and the guardrails pass. Otherwise Slack shows them as a dry run |
| High, Medium, Low | Nothing runs. Suggested actions are listed in Slack for an analyst to carry out |

Settings are at the top of the **Containment Guardrails** node in `SVC-ContainmentQueue`:

- `AUTO_CONTAINMENT`: `false` by default
- `PROTECTED_ASSETS`: hosts, accounts and buckets that are never contained automatically. Add your domain controllers and admin accounts before turning containment on

Missing or malformed targets, built-in and machine accounts, and private IPs (for firewall blocks) are always refused. PagerDuty pages are notifications, so they are sent for Critical alerts even in dry run.

Containment is decided by the rule, its severity and lookup results. Claude's output is only displayed, never used to pick an action. Alert text is passed to Claude marked as untrusted data, because log fields can contain attacker-written text.

## What is real and what is a placeholder

| Integration | Status |
|-------------|--------|
| Splunk REST and HEC, VirusTotal, AbuseIPDB, HIBP, Claude, Slack, PagerDuty, Microsoft Graph (sign-in history, revoke sessions), AWS (S3 Block Public Access, Cost Explorer) | Written for the vendor's real API |
| EDR isolate, firewall block, AD disable, asset database, ITSM change tickets | Placeholder: generic URL and body to replace with your product's API |
| Deactivate access keys, deny-all policy, revoke role session, terminate instances, remove Azure roles or VM extensions, NSG and storage firewall changes | Not implemented: listed in Slack as manual actions |

A lookup that fails or is not set up shows as unavailable and the alert still goes out.

---

## Setup

### 1. Run n8n

From this repo's folder:

```bash
docker run -it --rm \
  --name n8n \
  -p 5678:5678 \
  -v ~/.n8n:/home/node/.n8n \
  -v "$PWD":/workflows:ro \
  n8nio/n8n
```

Open `http://localhost:5678` and create the owner account.

### 2. Create credentials in n8n

Use these exact names so the import can match them. Only the first six are needed for the core flow.

| Credential name | Type | Header name | Value |
|-----------------|------|-------------|-------|
| Splunk Webhook Auth | Header Auth | e.g. `X-Webhook-Token` | a long random string |
| Splunk API Key | Header Auth | `Authorization` | `Bearer <Splunk token>` |
| Splunk HEC Token | Header Auth | `Authorization` | `Splunk <HEC token>` |
| VirusTotal API Key | Header Auth | `x-apikey` | your key |
| Claude API Key | Header Auth | `x-api-key` | your Anthropic key |
| Slack Bot Token | Slack API | | bot token with `chat:write` and `chat:write.public` |
| AbuseIPDB API Key | Header Auth | `Key` | your key |
| HIBP API Key | Header Auth | `hibp-api-key` | your key (paid) |
| PagerDuty API Key | Header Auth | `Authorization` | `Token token=<key>` |
| Microsoft Graph OAuth2 | OAuth2 API | | app with `AuditLog.Read.All` and permission to revoke sessions |
| AWS | AWS | | keys allowed `s3:PutBucketPublicAccessBlock` and `ce:GetCostAndUsage` |
| EDR API Key, Firewall API Key, AD API Key, Asset DB API Key, ITSM API Key | Header Auth | per product | only if you replace the placeholders |

### 3. Replace placeholders

Search the `.json` files for these before importing:

| Placeholder | Replace with |
|-------------|--------------|
| `YOUR-SPLUNK` | Splunk host. Port 8089 is used for searches and 8088 for HEC |
| `SOC_ONCALL_ID`, `SOC_LEAD_ID`, `SOC_TEAM_ID` | Slack user group IDs |
| `YOUR_PAGERDUTY_SERVICE_ID`, `YOUR_PAGERDUTY_EMAIL` | PagerDuty service, and the email of a PagerDuty user |
| `YOUR-EDR-API`, `YOUR-FIREWALL-API`, `YOUR-AD-API`, `YOUR-ASSET-DB`, `YOUR-ITSM` | Your product APIs, if you use them |

Slack channels used: `#security-critical`, `#security-alerts`, `#aws-security`, `#azure-security`, `#security-automation-errors`.

### 4. Import and publish

Use the CLI: it keeps the workflow IDs, so the links between workflows still work.

```bash
docker exec n8n n8n import:workflow --separate --input=/workflows
```

If you import through the UI instead, reselect the target workflow in every Execute Workflow node.

Then open each workflow, check its credentials, and publish the four `SVC-` workflows first, then the five playbooks, then `IR-Intake`. n8n will not publish a workflow that calls an unpublished one.

### 5. Connect Splunk

Save each search as an alert named after its rule (for example `pass_the_hash`), or add `| eval rule_id="pass_the_hash"`. Trigger it **for each result**, because Splunk's webhook action sends one result row per request. Webhook URL: `https://your-n8n-instance/webhook/splunk-alert`

The webhook requires the header from *Splunk Webhook Auth*, but Splunk's built-in webhook action only takes a URL and cannot send one. Either:

- put a reverse proxy in front of n8n that accepts only Splunk's address and adds the header, or
- set the webhook node's authentication to None and enter your Splunk server's IP in its **IP(s) Allowlist** option

Do not leave the webhook open: anyone who can reach it could trigger containment.

### Changing the Claude model

The model is set once, at the top of the **Build Claude Prompt** node in `SVC-ClaudeEnrichment` (currently `claude-sonnet-5-6`). Alert details, including hostnames, usernames and command lines, are sent to the Claude API.

---

## Testing

Send a sample alert (fictional data):

```bash
curl -X POST http://localhost:5678/webhook/splunk-alert \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Token: <your token>" \
  -d @samples/pass_the_hash.json
```

n8n replies `202` as soon as it receives the request. Validation problems show up in `#security-automation-errors`, not in the reply.

Offline checks (Node.js, no dependencies):

```bash
node scripts/validate-workflows.mjs   # connections, node references, workflow links, no inline secrets
node --test tests/*.test.mjs          # runs the Code node JavaScript against sample and bad data
```

The workflows were also imported into n8n 2.50.21 and run end to end against mock APIs on localhost, covering all 23 rules, API failures and rate limits. That run did not use real vendor accounts or a real Splunk server.

## Limitations

- Slack messages have no approve buttons. That needs a Slack interactivity endpoint and another workflow
- No deduplication: a rule that fires twice creates two incidents
- VirusTotal's free tier allows 4 lookups per minute. Above that, alerts go out without a VirusTotal score
- If a playbook crashes, the alert is only visible as a failed execution in n8n. Set an error workflow in n8n to be notified
- `admin_share_access` is raised to Critical at 10 or more targets, which patching or backup servers can reach. Add them to `PROTECTED_ASSETS`

To see which rules are noisy:

```spl
index=security_automation sourcetype="n8n:soar:incident"
| stats count as total_alerts, count(eval(auto_contained="true")) as auto_contained by rule_id
| sort - total_alerts
```
