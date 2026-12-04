# API Documentation – Incidents (5003), Threat Intelligence (5004), Playbooks (5009)

**Student:** Hayam Itani (every route is under `/hayam-itani`, and every response also carries the header `X-Student-Name`)

## Conventions

* Base URLs: `http://127.0.0.1:5003/hayam-itani`, `http://127.0.0.1:5004/hayam-itani`, `http://127.0.0.1:5009/hayam-itani`
* Same conventions as the Users / Audit / Notifications documentation: JSON bodies with
  `Content-Type: application/json` (otherwise **415**), max body 16 KB (**413**), `Authorization: Bearer <token>`
  from `POST /users/login`, case-insensitive enumerated values (`"high"` → `"High"`), and
  `?limit=` (1–500, default 100) / `?offset=` on list endpoints.
* Success format `{ "status": "success", "message": "...", "data": ... }`,
  error format `{ "status": "error", "message": "..." }`.
* Every rejected permission check returns **403** `User does not have permission to perform this operation`
  and is written to the audit log as `UNAUTHORIZED_ACCESS`; a missing/invalid/expired token returns **401**
  and is logged as `UNAUTHENTICATED_ACCESS`.
* Severities: `Low`, `Medium`, `High`, `Critical`.
  Incident categories: `Malware`, `Phishing`, `Unauthorized Access`, `Data Leakage`, `Denial of Service`,
  `Account Compromise`, `Other`.

| Code | Meaning |
|---|---|
| 400 | Validation error (missing field, bad format, invalid value, unexpected field, empty body, broken workflow rule) |
| 401 | Not authenticated (no token, malformed/invalid/expired/revoked token) |
| 403 | Authenticated but not allowed (role, or not the caller's own record) |
| 404 | Resource not found (incident, asset, user, threat, playbook, action) |
| 409 | Conflict (duplicate threat or step number, closed incident, completed action, concurrent change) |
| 503 | The Users service is unreachable (needed to check analysts / assigned users) |

---

# Service 3 – Incident Management (port 5003)

Incident object:
```json
{ "incident_id": 4, "title": "Customer data exposed",
  "description": "Customer table exported to an unknown external address", "category": "Data Leakage",
  "severity": "Critical", "reporter_id": 1, "asset_id": 3, "assigned_analyst_id": 2,
  "status": "Under Investigation", "next_allowed_status": "Mitigated",
  "created_at": "2026-10-19 12:11:28", "resolved_at": null,
  "notes": [ { "note_id": 1, "incident_id": 4, "analyst_id": 2,
               "content": "Checked VPN logs: 3 logins from 203.0.113.7 at night",
               "created_at": "2026-10-19 12:37:39" } ] }
```
Lifecycle: `Open` → `Under Investigation` → `Mitigated` → `Resolved` → `Closed`, one step at a time.
`resolved_at` is set when the incident becomes Resolved. Only an administrator closes an incident (D2).

## 1. Create Incident
**POST** `/incidents` — reports a cybersecurity incident; the reporter is the logged-in user.
Auth: Admin, Regular Employee. Analyst / Auditor → 403.

Request body (all required):
```json
{ "title": "Customer data exposed",
  "description": "Customer table exported to an unknown external address",
  "category": "Data Leakage", "severity": "Critical", "asset_id": 3 }
```
Validation: title 3–150 chars; description 5–2000 chars; category and severity from the lists above;
`asset_id` a positive integer of an existing asset; no `<` `>` or control characters; no unknown fields.

Response **201** `Incident created successfully` + the incident (status `Open`, no notes).
Errors: 400 `Missing required field(s): description, category, severity, asset_id`,
400 `Invalid severity. Allowed values: Low, Medium, High, Critical`; 401; 403;
404 `Asset with id 99999 not found`.
Side effects: `INCIDENT_CREATED` log; a **Critical** incident sends a Security Alert notification to every
active administrator.

## 2. Retrieve All Incidents
**GET** `/incidents?status=&severity=&limit=&offset=` — all incidents with status and assigned analyst, newest first.
Auth: Admin, Auditor (all incidents); Analyst (only incidents assigned to them); Regular Employee (only
incidents they reported) – decision D1.
Response **200**: `data` (incidents without notes), `count`, `total`, `filters`.
No match → 200 `No incidents match the criteria` with an empty list.
Errors: 400 `Unknown query parameter(s): colour`, 400 invalid status/severity filter; 401.

## 3. Retrieve Specific Incident
**GET** `/incidents/{id}` — complete incident including its investigation notes (oldest first).
Auth: Admin, Auditor (any); Analyst (assigned to them); Regular Employee (reported by them).
Response **200** `Incident retrieved successfully` + incident.
Errors: 400 `'id' must be a positive integer`; 401; 403 another person's incident;
404 `Incident with id 99999 not found`.

## 4. Assign Incident to Analyst
**PUT** `/incidents/{id}/assign` — Auth: Admin only.
```json
{ "analyst_id": 2 }
```
Rules: the incident exists and is not closed; the user exists (checked through the Users service,
`GET /internal/users/{id}`), has the **Security Analyst** role and is Active.
Response **200** `Incident assigned successfully` + incident with `assigned_analyst_id`.
Errors: 400 `User 'employee' is not a Security Analyst (role: Regular Employee)`; 401; 403 non-admin;
404 incident or user not found; 409 incident closed; 503 Users service unavailable.
Side effects: `INCIDENT_ASSIGNED` log; the analyst receives an **Incident Assignment** notification
(`Incident #4 assigned to you`).

## 5. Update Incident Status
**PUT** `/incidents/{id}/status` — Auth: Admin; Analyst (only incidents assigned to them).
```json
{ "status": "Under Investigation" }
```
Response **200** `Incident status updated from Open to Under Investigation` + incident, plus
`previous_status` and `new_status`.
Errors: 400 `Invalid status transition from Open to Closed. Next allowed status: Under Investigation`
(also logged as `INVALID_STATUS_TRANSITION`, Warning); 400 unknown status value; 400
`Assign the incident to a Security Analyst before starting the investigation`; 401;
403 not assigned to the analyst, or an analyst trying to close (D2); 404; 409 changed by another request.
Side effects: `INCIDENT_STATUS_CHANGED` log.

## 6. Add Investigation Notes
**POST** `/incidents/{id}/notes` — Auth: Admin; Analyst (only incidents assigned to them).
```json
{ "content": "Checked VPN logs: 3 logins from 203.0.113.7 at night" }
```
Content 1–2000 chars (multi-line allowed).
Response **201** `Investigation note added successfully` with `data.note` (the new note) and
`data.incident` (the incident with all its notes). Each note is linked to one incident by the foreign
key `investigation_notes.incident_id`.
Errors: 400 `Missing required field(s): content`; 401; 403; 404;
409 `Incident #4 is closed; notes can no longer be added`.
Side effects: `INCIDENT_NOTE_ADDED` log.

## 7. Run Incomplete Workflow Check (Sprint 2 – Incomplete Workflow Alerts)
**POST** `/incidents/workflow-alerts/run` — Auth: Admin, or a scheduler with the internal service key
(`X-Service-Key`). No body, no query parameters.
Finds unfinished incidents (not `Resolved`/`Closed`) that have waited too long and sends each alert **once** as a
`System Notification` to the person responsible:

| Alert type | Late when | Sent to |
|---|---|---|
| `UNASSIGNED_INCIDENT` | no analyst `WORKFLOW_UNASSIGNED_MINUTES` (default 240) after it was reported | every active administrator |
| `STALLED_INVESTIGATION` | assigned, and no assignment, status change or note for `WORKFLOW_STALLED_MINUTES` (default 1440) | the assigned analyst |

```json
{ "status": "success",
  "message": "Incident workflow check finished: 2 alert(s) sent, 0 already sent before, 0 failed",
  "data": { "checked_at": "2026-12-04 10:41:20",
            "time_limits_minutes": { "unassigned_incident": 240, "stalled_investigation": 1440 },
            "sent": [ { "alert_type": "STALLED_INVESTIGATION", "item_id": 2, "user_id": 2,
                        "title": "No progress on incident #2", "waiting_since": "2026-12-03 09:12:40",
                        "waiting_minutes": 1528, "alert_id": 2, "notification_id": 8 } ],
            "already_sent": [], "failed": [] },
  "counts": { "sent": 1, "already_sent": 0, "failed": 0 } }
```
Each alert is stored in `workflow_alerts` before the notification is sent, with
`UNIQUE (alert_type, item_id, user_id, since)`, so the same wait is never reported twice, even by two checks
running at the same time. `since` is when the waiting started: after new activity (e.g. a note) a later stall is
reported again. If the Notification service does not accept an alert, it is listed under `failed` with the reason
and not stored, so the next check tries again; if the Users service is down, only the administrator alerts fail.
Errors: 400 `Unknown query parameter(s): ...`; 401; 403 Analyst/Auditor/Employee.
Side effects: `WORKFLOW_CHECK_RUN` log (Warning when an alert failed).
Settings (`.env`, optional, whole minutes): `WORKFLOW_UNASSIGNED_MINUTES`, `WORKFLOW_STALLED_MINUTES`,
`WORKFLOW_CHECK_EVERY_MINUTES` (default `0` = off; above 0 the service also runs the check by itself every that
many minutes, logged as `The automatic check ...`). A wrong value stops the service at start with a message naming it.
`incidents.last_activity_at` (new column) is set when an incident is reported, assigned, changes status or gets
a note; databases made before Sprint 2 get the column automatically at start (`shared/db.py`, `ADDED_COLUMNS`).

## 8. Retrieve Workflow Alerts (Sprint 2)
**GET** `/incidents/workflow-alerts?alert_type=&limit=&offset=` — Auth: Admin, Auditor.
Incident alerts sent so far, newest first: `alert_id`, `alert_type`, `item_id` (incident id), `user_id`, `since`,
`title`, `notification_id`, `sent_at`; plus `count`, `total`, `filters`. Nothing sent → 200
`No workflow alerts have been sent`. `alert_type`: `UNASSIGNED_INCIDENT` or `STALLED_INVESTIGATION`.
Errors: 400 invalid `alert_type`, unknown parameter, bad `limit`/`offset`; 401; 403 Analyst/Employee.

---

# Service 4 – Threat Intelligence (port 5004)

Threat object:
```json
{ "threat_id": 1, "threat_type": "IP Address", "threat_value": "203.0.113.45",
  "description": "Command-and-control server seen in VPN logs", "severity": "High",
  "source": "Internal SOC", "date_added": "2026-10-19 13:03:44" }
```
Types and accepted value formats:

| Type | Format |
|---|---|
| `IP Address` | valid IPv4 or IPv6 (`999.10.10.1` → 400) |
| `Domain` | letters/digits/hyphens labels, at least one dot, letters-only TLD, stored in lower case |
| `File Hash` | hexadecimal, 32 (MD5), 40 (SHA-1) or 64 (SHA-256) characters, stored in lower case |
| `Malware Signature`, `Other` | free text, 2–255 chars |

The same type + value cannot be stored twice (checked first, and enforced by `UNIQUE (threat_type, threat_value)`).
Values are normalised before the check, so `LOGIN-UPDATE.EXAMPLE` is a duplicate of `login-update.example`.

## 1. Add Threat Indicator
**POST** `/threats` — Auth: Admin only.
```json
{ "threat_type": "IP Address", "threat_value": "203.0.113.45",
  "description": "Command-and-control server seen in VPN logs", "severity": "High", "source": "Internal SOC" }
```
All fields required; description 3–1000 chars; source 2–100 chars.
Response **201** `Threat indicator added successfully` + threat.
Errors: 400 `Invalid IP address: '999.10.10.1'`, `Invalid domain: 'not a domain'`, `Invalid file hash: ...`,
`Invalid threat_type. Allowed values: ...`, `Request body cannot be empty`; 401; 403 Analyst/Auditor/Employee;
409 `IP Address '203.0.113.45' already exists (threat id 1)`.
Side effects: `THREAT_CREATED` log; a **High** or **Critical** indicator sends a **Threat Alert**
notification to every active analyst.

## 2. Retrieve All Threat Indicators
**GET** `/threats?limit=&offset=` — Auth: Admin, Analyst, Auditor. Employee → 403.
Response **200**: `data` (type, value, description, severity, source, date added), `count`, `total`, newest first.

## 3. Retrieve Specific Threat Indicator
**GET** `/threats/{id}` — Auth: Admin, Analyst, Auditor.
200 threat; 400 non-numeric id; 404 `Threat indicator with id 99999 not found`.

## 4. Search Threat Indicators
**GET** `/threats/search` — Auth: Admin, Analyst, Auditor (D3). Employee → 403.
At least one criterion is required (else 400). Criteria are combined with AND.

| Parameter | Filter |
|---|---|
| `type` | exact threat type |
| `value` | part of the value (contains) |
| `severity` | exact |
| `source` | part of the source (contains) |

Response **200** with `data`, `count`, `total`, `filters`. No match → 200
`No threat indicators match the search criteria` and an empty list.
Example: `/threats/search?type=Domain&severity=Critical`.
Errors: 400 `Unknown search parameter(s): colour`, 400 no criterion, 400 invalid type/severity; 401; 403.
Security: values go into the SQL only as parameters (`LIKE ? ESCAPE '\'`, with `%` and `_` escaped), so
`?value=' OR '1'='1` is treated as plain text and matches nothing.

## 5. Update Threat Information
**PUT** `/threats/{id}` — Auth: Admin only. Updatable: `description`, `severity`, `source` (at least one).
```json
{ "severity": "Critical", "description": "Confirmed by a second source" }
```
Response **200** `Threat indicator updated successfully` + updated threat, plus `previous` with the old
values of the changed fields. Same values again → 200 `No changes: the values sent are the same as the stored ones`.
Errors: 400 `threat_type and threat_value cannot be changed: they identify the indicator. Delete it and add a
new one instead`; 400 invalid severity / empty body / unknown field; 401; 403; 404.
Side effects: `THREAT_UPDATED` log listing each change (e.g. `severity 'Medium' to 'Critical'`).

## 6. Delete Threat Indicator
**DELETE** `/threats/{id}` — Auth: Admin only.
Response **200** `Threat indicator deleted successfully` with `threat_id`, `threat_type`, `threat_value`.
Errors: 401; 403 (Analyst, logged as `UNAUTHORIZED_ACCESS`); 404.
Side effects: `THREAT_DELETED` log (Warning). The indicator's feed results (below) are deleted with it.

## 7. Enrich Threat Indicator (Sprint 2 – External Threat-Intelligence Feed)
**POST** `/threats/{id}/enrich` — Auth: Admin, Analyst. No body.
Asks the outside threat-intelligence feed about the indicator (`IP Address`, `Domain` or `File Hash`) and stores
its answer converted to our format. Locally the feed is the mock in `mock_threat_feed/` (port 5010, made-up data).
```json
{ "status": "success", "message": "Threat indicator enriched from MockIntel",
  "data": { "threat": { "threat_id": 1, "threat_value": "203.0.113.66", "severity": "Medium", "...": "..." },
            "enrichment": { "source": "MockIntel", "found": true, "risk_score": 92, "verdict": "Malicious",
                            "suggested_severity": "Critical", "categories": ["botnet", "ssh-bruteforce"],
                            "first_seen": "2025-11-01 00:00:00", "last_seen": "2026-11-28 09:15:00",
                            "report_count": 41, "retrieved_at": "2026-12-04 10:00:00" } },
  "data_quality": { "cleaned_fields": [], "ignored_fields": ["comment"] } }
```
Risk score → verdict / suggested severity: 90–100 Malicious / Critical, 75–89 Malicious / High,
40–74 Suspicious / Medium, 0–39 Low risk / Low. The suggestion never changes the stored indicator.

Outside data is treated as untrusted: only known fields are read (free text and unknown fields are dropped and
listed in `ignored_fields`); bad tags, impossible dates or counts are dropped and listed in `cleaned_fields`; the
answer must be JSON and at most 64 KB; redirects are not followed; the internal service key is never sent.

| Case | Response |
|---|---|
| Feed has no record | 200 `MockIntel has no information about this indicator`, `found: false` (stored) |
| `Malware Signature` / `Other` | 400 `The threat-intelligence feed only covers IP Address, Domain, File Hash indicators, not ...` |
| Feed down or slower than `THREAT_FEED_TIMEOUT_SECONDS` (default 3) | 503 `Threat-intelligence feed MockIntel is unavailable: no answer within 3 seconds. Try again later` |
| Feed sends unusable data (e.g. risk `"very high"`, another indicator) | 502 `Threat-intelligence feed MockIntel sent data that cannot be used: ...` |

Errors also: 400 non-numeric id; 401; 403 Auditor/Employee; 404. Nothing is stored on 502/503.
Side effects: `THREAT_ENRICHED` log, or `THREAT_FEED_FAILED` (Warning) on 502/503.
Settings (`.env`, optional): `THREAT_FEED_URL` (default `http://127.0.0.1:5010`), `THREAT_FEED_NAME` (default
`MockIntel`), `THREAT_FEED_TIMEOUT_SECONDS` (default `3`).

## 8. Retrieve Threat Enrichment (Sprint 2)
**GET** `/threats/{id}/enrichment` — Auth: Admin, Analyst, Auditor.
200 with `threat` and `enrichments` (one per feed, newest first); never enriched → 200
`This indicator has not been enriched yet` and an empty list. 400 non-numeric id; 404.

---

# Service 9 – Security Playbook and Response Automation (port 5009)

Playbook object (with its ordered response actions):
```json
{ "playbook_id": 1, "name": "Phishing response", "description": "Steps when a phishing email is reported",
  "incident_category": "Phishing", "severity": "High", "created_by": 1, "created_at": "2026-10-19 13:28:40",
  "action_count": 2, "progress": { "completed": 1, "total": 2 },
  "actions": [
    { "action_id": 1, "playbook_id": 1, "description": "Isolate the affected mailbox", "step_number": 1,
      "status": "Completed", "assigned_user_id": null, "completed_at": "2026-10-19 13:53:18" },
    { "action_id": 2, "playbook_id": 1, "description": "Block the sender domain", "step_number": 2,
      "status": "In Progress", "assigned_user_id": 2, "completed_at": null } ] }
```
Action status: `Pending` → `In Progress` → `Completed`, one step at a time; Completed is final.
A step cannot start while an earlier step of the same playbook is unfinished (D4).
Step numbers are unique within a playbook (`UNIQUE (playbook_id, step_number)`).

## 1. Create Response Playbook
**POST** `/playbooks` — Auth: Admin only. `created_by` is the logged-in administrator.
```json
{ "name": "Phishing response", "description": "Steps when a phishing email is reported",
  "incident_category": "Phishing", "severity": "High" }
```
All fields required; name 3–150 chars; description 3–1000 chars.
Response **201** `Playbook created successfully` + playbook (no actions yet).
Errors: 400 `Missing required field(s): name`, invalid severity, `Invalid incident_category. Allowed values: ...`;
401; 403 non-admin. Side effects: `PLAYBOOK_CREATED` log.

## 2. Retrieve All Playbooks
**GET** `/playbooks?incident_category=&severity=&limit=&offset=` — Auth: Admin, Analyst, Auditor. Employee → 403.
Response **200**: `data` (playbooks with `action_count` and `progress`, without the action list), `count`,
`total`, `filters`. Errors: 400 unknown parameter / invalid filter; 401; 403.

## 3. Retrieve Specific Playbook
**GET** `/playbooks/{id}` — Auth: Admin, Analyst, Auditor.
200 playbook with its actions in step order; 400 non-numeric id; 404 `Playbook with id 99999 not found`.

## 4. Add Response Action
**POST** `/playbooks/{id}/actions` — Auth: Admin, Analyst.
```json
{ "description": "Block the sender domain", "step_number": 2, "assigned_user_id": 2 }
```
`description` (3–500 chars) and `step_number` (positive integer) required; `assigned_user_id` optional,
checked through the Users service (must exist and be Active).
Response **201** `Response action added successfully` with `data.action` (status `Pending`) and
`data.playbook` (all steps in order).
Errors: 400 `'step_number' must be a positive integer`; 401; 403 Auditor/Employee;
404 playbook or user not found; 409 `Step 2 already exists in playbook #1`; 503 Users service unavailable.
Side effects: `RESPONSE_ACTION_ADDED` log; the assigned user receives a System Notification.

## 5. Update Response Action Status
**PUT** `/actions/{id}/status` — Auth: Admin, Analyst. At least one of:
```json
{ "status": "Completed", "assigned_user_id": 2, "completion_date": "2026-10-19" }
```
`completed_at` is set automatically when the status becomes Completed (or taken from `completion_date`,
which may not be in the future or before the playbook was created).
Response **200** `Response action updated successfully` + action, plus `previous_status`.
Errors: 400 `Invalid status transition from Pending to Completed. Next allowed status: In Progress`;
400 `Complete step(s) 1 of this playbook first`; 400 `completion_date can only be set when the status
becomes Completed`; 400 invalid status; 401; 403 Employee/Auditor; 404 action or user not found;
409 `Action #1 is completed; completed actions cannot change`.
Side effects: `RESPONSE_ACTION_UPDATED` log for every change (old and new status), which keeps the
execution history of each action; a newly assigned user is notified.

## 6. Delete Playbook
**DELETE** `/playbooks/{id}` — Auth: Admin only.
Response **200** `Playbook deleted successfully` with `playbook_id` and `actions_deleted`
(its response actions are deleted with it: `ON DELETE CASCADE`).
Errors: 401; 403 (Analyst, logged as `UNAUTHORIZED_ACCESS`); 404 `Playbook with id 3 not found`.
Side effects: `PLAYBOOK_DELETED` log (Warning).

## 7. Security Response Recommendation (Sprint 2)
**GET** `/playbooks/recommendations?incident_id={id}` — Auth: Admin; Analyst only for an incident assigned to
them. Auditor/Employee → 403.
Suggests the best playbooks for an incident and how urgently to respond (remediation priority), with the reason
for every point. Read only: no step is started and nothing is stored; the analyst decides.
```json
{ "status": "success", "message": "3 playbook(s) recommended for incident #1",
  "data": {
    "incident": { "incident_id": 1, "title": "Customer database contacting a known bad address",
                  "category": "Malware", "severity": "High", "status": "Open", "asset_id": 3,
                  "assigned_analyst_id": 2 },
    "remediation_priority": { "level": "P1", "label": "Immediate", "score": 11, "reasons": [
        "Incident severity is High (+3)",
        "Affected asset 'Customer database' has Critical criticality (+3)",
        "2 open vulnerabilities on the asset (1 Critical, 1 High) (+3)",
        "Known threat indicator named in the incident: 198.51.100.77 (High) (+2)" ] },
    "recommended_playbooks": [
      { "playbook_id": 1, "name": "Malware containment", "incident_category": "Malware", "severity": "Critical",
        "steps": 3, "score": 65, "reasons": [ "Written for Malware incidents (+50)",
        "Severity one level apart: Critical playbook for a High incident (+10)", "Has 3 response step(s) ready (+5)" ] },
      { "...": "best first, at most 3" } ],
    "context": { "asset": { "asset_id": 3, "asset_name": "Customer database", "criticality_level": "Critical" },
                 "open_vulnerabilities": { "Critical": 1, "High": 1 },
                 "matched_threats": [ { "threat_id": 1, "threat_type": "IP Address",
                                        "threat_value": "198.51.100.77", "severity": "High" } ] } } }
```
Data used (read from the shared database, never changed): the incident (category, severity, title, description),
the criticality of its asset, the open vulnerabilities on that asset (not `Resolved`/`Closed`), and the stored
threat indicators that the title or description names as a whole value (`10.0.0.1` does not match `10.0.0.15`).

| Part | Rule (default numbers, from `playbook_service/recommendation_rules.json`) |
|---|---|
| Remediation priority | incident severity Low 1 / Medium 2 / High 3 / Critical 4 + asset criticality Low 0 / Medium 1 / High 2 / Critical 3 + open vulnerabilities Low 0 / Medium 0.5 / High 1 / Critical 2 each (at most 3) + named indicators Low 0 / Medium 1 / High 2 / Critical 3 each (at most 3) → **P1** Immediate ≥ 9, **P2** High ≥ 6, **P3** Medium ≥ 3, **P4** Low |
| Playbook score | same category +50, or the general `Other` category +15 (other categories are not considered); same severity +25, one level apart +10; has steps +5 |
| Which playbooks | score at least 30, best 3; same score → more steps first, then the older playbook |

No playbook reaches the minimum → 200 `No playbook matches incident #3 (Data Leakage, Low); remediation priority
only` with an empty `recommended_playbooks` and the priority.
Errors: 400 `incident_id is required, e.g. ?incident_id=1`, `'incident_id' must be a positive integer`,
`Unknown query parameter(s): ...`; 401; 403 (logged as `UNAUTHORIZED_ACCESS`); 404 `Incident with id 99999 not found`.
Settings: the numbers can be changed in the rules file without changing code; another file can be used with
`RECOMMENDATION_RULES_PATH` in `.env`. The file is checked when the service starts, and a wrong value stops the
start with a message naming it (e.g. `'priority.levels' must go from the highest minimum down to 0`).

## 8. Run Incomplete Workflow Check (Sprint 2 – Incomplete Workflow Alerts)
**POST** `/playbooks/workflow-alerts/run` — Auth: Admin, or a scheduler with the internal service key.
Same behaviour and response as the Incident service check, for one alert type:

| Alert type | Late when | Sent to |
|---|---|---|
| `PENDING_RESPONSE_STEP` | the step could start (every lower step of its playbook is `Completed`) but is still `Pending` `WORKFLOW_PENDING_STEP_MINUTES` (default 1440) later | the assigned user, or every active administrator when nobody is assigned |

A step can start from the later of: when it was added, and when the step before it was completed. A step that
waits for an earlier step is never late. `response_actions.created_at` (new column) is saved when a step is added;
steps from before Sprint 2 count from the playbook's creation. Notification title, e.g.
`Step 1 of playbook 'Account lockout response' is still Pending`.
Errors: 400 unknown query parameter; 401; 403 Analyst/Auditor/Employee. Side effects: `WORKFLOW_CHECK_RUN` log.

## 9. Retrieve Workflow Alerts (Sprint 2)
**GET** `/playbooks/workflow-alerts?limit=&offset=` — Auth: Admin, Auditor.
Response-step alerts sent so far (`item_id` = action id), same fields as the incident list.
Errors: 400 unknown parameter / bad `limit`/`offset`; 401; 403 Analyst/Employee.
