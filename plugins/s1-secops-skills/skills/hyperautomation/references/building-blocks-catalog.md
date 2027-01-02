# Building Blocks Catalog, Reusable SOAR Patterns

This catalog is mined from **1,205 production workflows** (17,899 action steps) running on a
SentinelOne tenant. Every building block here was observed in real flows,
with usage counts so you know what's load-bearing and what's a one-off.

For **which integrations exist and what actions each offers**, search the action library with
`scripts/find_action.py` (3,690 packaged actions across 226 integrations, index in
`action-library-index.md`); `integration-catalog.md` shows which of them workflows use most, plus the
ad-hoc calls and the 52 custom integrations.

Read this when you need to:

- **Pick the right action** for a given step (Section A, Atomic Blocks).
- **Compose multi-action idioms** like "page through a Slack list", "branch on success/fail",
  "hash-enrich an alert" (Section B, Composite Patterns).
- **Bootstrap a SOAR flow** for one of the common security use cases (Section C, Recipes).
- **Avoid the same mistakes** the corpus already paid for (Section E, Anti-patterns).

For exact field-by-field schemas, cross-reference `building-blocks.md`. For function syntax,
cross-reference `functions-reference.md`. For end-to-end JSON envelopes, cross-reference
`workflow-schema.md`.

---

## Action-type prevalence in production flows (all 19)

This is the complete set of action types **observed** across 1,244 workflows on 7 tenants. It is
usage-derived, not the product's declared list, and no API returns the declared one. If a type is
not in this table, it is not in the corpus; do not invent one. See **Known gap: SQL action**
below before concluding a type does not exist at all.

| Rank | Type | Count | Class | Tag |
|------|------|------:|-------|-----|
| 1 | `http_request` | 5,418 | I/O | core or integration |
| 2 | `variable` | 4,496 | State | core |
| 3 | `condition` | 2,824 | Control | core |
| 4 | `loop` | 881 | Control | core |
| 5 | `singularity_response_trigger` | 706 | Trigger | core |
| 6 | `send_email` | 602 | I/O | core |
| 7 | `break_loop` | 347 | Control | core |
| 8 | `data_formation` (not released: never emit, use `variable`) | 328 | State | core |
| 9 | `manual_trigger` | 267 | Trigger | core |
| 10 | `snippet` | 259 | Composition | core |
| 11 | `delay` | 227 | Control | core |
| 12 | `wait_for_slack` | 187 | Sync | core |
| 13 | `http_trigger` | 126 | Trigger | core |
| 14 | `scheduled_trigger` | 94 | Trigger | core |
| 15 | `create_interaction` | 41 | Sync | core |
| 16 | `wait_for_interaction` | 39 | Sync | core |
| 17 | `llm` | 16 | AI | core |
| 18 | `email_trigger` | 13 | Trigger | core |
| 19 | `snippet_20` | 5 | Composition | core |

Of the 5,418 HTTP requests, **4,701 (87%) are integration-backed** (carry an `integration_id`)
and **717 (13%) are core HTTP** (raw URL, OAuth/API key in headers).

`llm` is a native action type (see `building-blocks.md` → **LLM**); it is not an OpenAI
`http_request`.

### Known gap: SQL action

The S-26.2 Operations Center guide documents an **SQL action** (run a query against PostgreSQL,
MySQL or MSSQL, with Simulate Output and Test), under *Singularity Hyperautomation > Workflow
Creation and Management > SQL actions in Singularity Hyperautomation*. It appears in **zero**
workflows across all 7 tenants sampled, so its JSON `type` string, `data` fields and connection
model are **unverified**. Do not guess them. To resolve: add one in the console UI, export the
workflow, and read the `type` off the exported action; then document it here.

Every other action described in the S-26.2 docs (HTTP Request, Loop, Break, Condition, Send
Email, Delay, Create Interaction, Wait for Interaction, Variables, and all five trigger types) is
covered by the table above.

### Released after the corpus: Switch (26.3.6)

The **Switch** action (`"type": "switch"`, release 26.3.6) is not in the corpus, so it has no
count above. It is a real product type, not an invention; see **A18** below and
`building-blocks.md` → **Switch**. Three of its fields are not yet confirmed from an export.

### In the table but not released: `data_formation`

`data_formation` is in existing workflows (rank 8) but is not a released action type. Never emit it; see **A11**.

---

## Section A, Atomic Blocks

Each block lists: **purpose**, **copy-paste shape** (only the fields you actually need to think
about, the rest can be defaulted from `building-blocks.md`), **real example from the corpus**,
and **when to reach for it**.

---

### A1. Singularity Response Trigger (most common alert-driven entry point)

**Purpose**: fire a workflow when a SentinelOne alert / misconfiguration / vulnerability /
activity is created or updated.

**Real shape, high/critical EDR alert filter (most common in corpus)**:

```json
{
  "type": "singularity_response_trigger",
  "tag": "core_action",
  "data": {
    "name": "Singularity Response Trigger",
    "action_type": "singularity_response_trigger",
    "filter_groups": [{
      "condition": {
        "operator": "and",
        "conditions": [
          { "input_value": "severity", "compared_value": "[\"HIGH\",\"CRITICAL\"]", "comparison_operator": "in" },
          { "input_value": "detectionSource.product", "compared_value": "[\"EDR\"]", "comparison_operator": "in" }
        ]
      },
      "is_disabled": false,
      "run_automatically": false,
      "event_type": "alert",
      "event_subtypes": ["CREATE"]
    }]
  }
}
```

**Event-type mix in the corpus**: `alert` (406), `misconfiguration` (15), `vulnerability` (10),
`activity` (3). **Subtype mix**: `CREATE` (434), `UPDATE` (26).

**Filter-input fields most used**:
`severity`, `detectionSource.product`, `analystVerdict`, `confidenceLevel`, `status`, `name`.

**Compared-value formatting note**: when `comparison_operator` is `in`, `compared_value` must be
a **JSON-encoded string** of an array, e.g. `"[\"HIGH\",\"CRITICAL\"]"`, not a literal array.
This is how every active flow encodes it.

**Reach for it when**: you want the workflow to run automatically off the SentinelOne alerting
stream. Set `run_automatically: false` if the analyst should approve via the Singularity Response
console; set `true` for fully automated response.

---

### A2. Manual Trigger (analyst-initiated)

**Purpose**: run-on-demand. Two flavors: static (no input) and dynamic (analyst fills a form).

**Static shape (151 of 151 manual triggers in active flows use this)**:

```json
{
  "type": "manual_trigger",
  "tag": "core_action",
  "data": {
    "name": "Manual Trigger",
    "action_type": "manual_trigger",
    "trigger_type": "static",
    "dynamic_properties": null,
    "static_payload": "{}"
  }
}
```

**Dynamic shape (form-driven)**:

```json
{
  "type": "manual_trigger",
  "tag": "core_action",
  "data": {
    "name": "Manual Trigger",
    "action_type": "manual_trigger",
    "trigger_type": "dynamic",
    "dynamic_properties": {
      "Hostname": {
        "title": "Hostname",
        "description": "Endpoint to investigate",
        "index": 0,
        "type": "text",
        "validation": { "required": true, "min_length": null, "max_length": null }
      }
    },
    "static_payload": "{}"
  }
}
```

Reference: `{{manual-trigger.data.Hostname}}`.

**Reach for it when**: building an investigation playbook, a one-off remediation, or a
parameterized hunt that an analyst kicks off from the console.

---

### A3. Scheduled Trigger

**Purpose**: run on a cadence. Three patterns observed: `daily` (11), `weekly` (7), `interval`
(6 with units `hours` 3/6/12 and `minutes` 10/15).

**Daily at a fixed local time**:

```json
{
  "type": "scheduled_trigger",
  "tag": "core_action",
  "data": {
    "name": "Scheduled Trigger",
    "action_type": "scheduled_trigger",
    "schedule_method": "daily",
    "until": null,
    "max_runs": 1,
    "schedule_value": [{
      "schedule_method": "daily",
      "minute": 0,
      "hour": 8,
      "tz": "America/Los_Angeles"
    }],
    "start_at_method": "immediately",
    "start_at": null,
    "ends_on": "never"
  }
}
```

**Every N hours (interval)**:

```json
{
  "schedule_method": "interval",
  "schedule_value": [{
    "schedule_method": "interval",
    "interval_unit": "hours",
    "interval_value": 6,
    "tz": "America/Los_Angeles"
  }],
  "start_at_method": "date",
  "start_at": "2026-02-17T04:28:29.000Z",
  "ends_on": "never",
  "max_runs": 1
}
```

**Weekly on a specific day** uses `week_day` (0=Sun … 6=Sat).

**Reach for it when**: hourly/daily IOC ingest, weekly hygiene reports, periodic data-lake
queries that drop results into a ticket.

---

### A4. HTTP Trigger (Webhook)

**Purpose**: expose a public webhook URL that any external system can POST to. The console
generates a unique `url_identifier` (UUID) baked into the URL.

**Real shape**:

```json
{
  "type": "http_trigger",
  "tag": "core_action",
  "data": {
    "name": "HTTP Trigger",
    "action_type": "http_trigger",
    "url_identifier": "<auto-generated-uuid>",
    "supported_methods": { "get": true, "post": true },
    "response_status_code": 200,
    "response_body": "{\"Status\": \"OK\"}",
    "response_content_type": "application/json",
    "response_headers": {},
    "include_headers": true,
    "allow_empty_request_body": true,
    "dedup_include": null,
    "dedup_exclude": null,
    "dedup_interval_seconds": 180,
    "condition": null
  }
}
```

**De-duplication**: `dedup_interval_seconds` collapses identical webhook payloads inside a sliding
window (180s = 3 minutes is the default in active flows).

Reference incoming data: `{{http-trigger.body.<field>}}`, `{{http-trigger.query_params.<key>}}`,
`{{http-trigger.headers.<header>}}`.

**Reach for it when**: ingesting events from a third-party SIEM, ITSM, or chatops bot. Pair with
a Condition action that checks `{{http-trigger.headers.X-Auth-Token}}` to gate access.

---

### A5. Email Trigger (rare, 1 occurrence)

```json
{
  "type": "email_trigger",
  "tag": "core_action",
  "data": {
    "name": "Email Trigger",
    "action_type": "email_trigger",
    "mark_as_read": true,
    "email_method": null
  }
}
```

Reference: `{{email-trigger.subject}}`, `{{email-trigger.body}}`,
`{{email-trigger.from}}`, `{{email-trigger.attachments}}`.

**Reach for it when**: ingesting phishing reports forwarded to a mailbox, or processing low-
volume inbound email tickets. Only one active flow uses this, a strong signal that webhook-
style ingest is preferred.

---

### A6. Variable (state)

**Purpose**: assign a named value (literal, expression, or JSON object) for downstream reference.
Most-used pattern is **single-variable per action** (97 of the 100 most-named Variable actions
are simply called "Variable" with one entry).

**Single literal**:

```json
{
  "type": "variable",
  "tag": "core_action",
  "data": {
    "name": "VT Hash Found and Suspicious",
    "action_type": "variable",
    "variables": [
      { "name": "vt_verdict", "value": "suspicious", "should_use_as_output": false, "is_secret": false }
    ],
    "variables_scope": "local"
  }
}
```

**Expression (most common in corpus, `Function.DEFAULT` for safe field access)**:

```json
{
  "data": {
    "name": "Alert Hash",
    "action_type": "variable",
    "variables": [{
      "name": "alert-hash",
      "value": "{{Function.DEFAULT(Function.DEFAULT(singularity-response-trigger.data.process.file.sha256, singularity-response-trigger.data.process.file.sha1), \"no-hash\")}}",
      "should_use_as_output": false,
      "is_secret": false
    }],
    "variables_scope": "local"
  }
}
```

**Multi-variable in one action, only safe when none of the values reference each other**:

```json
{
  "data": {
    "name": "Forbidden Words",
    "variables": [
      { "name": "forbidden_words", "value": "[\"dreary\", \"quaint\", \"weak\", \"weary\"]", "is_secret": false },
      { "name": "censoring_enabled", "value": "true", "is_secret": false }
    ],
    "variables_scope": "local"
  }
}
```

`variables_scope`: `"local"` (visible only in this run) or `"global"` (persists across runs of
this workflow). Reference with `{{local_var.x}}` or `{{global_var.x}}`.

**See anti-pattern E1** for the cross-variable-reference rule.

---

### A7. Condition (branching)

**Purpose**: split control flow on a comparison. The corpus uses **`condition_type: "multi"`
universally** (1,697 of 1,697), even for single comparisons. Stick with multi.

**Operator distribution in active flows**:

| Operator | Count |
|----------|------:|
| `equals` | 1,105 |
| `not_equals` | 271 |
| `greater_than_or_equals` | 194 |
| `greater_than` | 168 |
| `contains` | 34 |
| `in` | 1 |

**Real shape**:

```json
{
  "type": "condition",
  "tag": "core_action",
  "data": {
    "name": "Alert has Hash",
    "action_type": "condition",
    "condition_type": "multi",
    "condition": null,
    "conditions": [
      { "input_value": "{{local_var.alert-hash}}", "compared_value": "no-hash", "comparison_operator": "not_equals" }
    ],
    "conditions_relationship": "and"
  }
}
```

**Multiple AND clauses**:

```json
"conditions": [
  { "input_value": "{{search-for-file-hash.status_code}}", "compared_value": "200", "comparison_operator": "equals" },
  { "input_value": "{{search-for-file-hash.body.data.attributes.last_analysis_stats.malicious}}", "compared_value": "0", "comparison_operator": "greater_than" }
],
"conditions_relationship": "and"
```

**Edge wiring**: `connected_to[].custom_handle` is `"true"` or `"false"`.

**Reach for it when**: branching on HTTP status, analyst verdict, severity, presence of a field,
result of an enrichment lookup.

---

### A8. Loop (iteration)

**Purpose**: iterate over an array (`dynamic`), run a fixed N times (`fixed`), or loop until a
`break_loop` fires (`while`).

**Dynamic loop (the only flavor seen in active flows, 498/498)**:

```json
{
  "type": "loop",
  "tag": "core_action",
  "data": {
    "name": "Iterate Users",
    "action_type": "loop",
    "loop_type": "dynamic",
    "number_of_iterations": 1,
    "object_to_iterate": "{{local_var.users}}",
    "is_parallel": false
  }
}
```

**Wiring**:

- The loop's `connected_to` entry that points at the **first inner action** must use
  `"custom_handle": "inner"`.
- Every inner action sets `"parent_action": <loop_export_id>`.
- After the inner subgraph finishes, the loop's *other* `connected_to` entry (with
  `"custom_handle": null` or omitted) points to the action that runs once after the loop ends.

**References inside the loop**: `{{loop.item}}`, `{{loop.item.field}}`,
`{{loop.index}}`. (Top-30 referenced action slugs include `iterate-column-values` 221x and
`iterate-users` 77x, both loop bodies.)

**Parallel execution**: set `is_parallel: true` for fan-out (rare in corpus, most loops are
sequential to keep API rate limits sane).

---

### A9. Break Loop

**Purpose**: terminate the enclosing loop. Always sits inside a `condition` branch.

```json
{
  "type": "break_loop",
  "tag": "core_action",
  "data": { "name": "Break Loop", "action_type": "break_loop" }
}
```

`parent_action` = the loop's `export_id`. `connected_to` = `[]` (it's a sink).

**Most common partner pattern**: pagination loops. The break fires when
`{{list-channels.body.response_metadata.next_cursor}}` is empty.

---

### A10. Delay

**Purpose**: pause N seconds / minutes / hours.

```json
{
  "type": "delay",
  "tag": "core_action",
  "data": { "name": "Delay 5 seconds", "action_type": "delay", "time_unit": "seconds", "value": 5 }
}
```

**Reach for it when**: rate-limit cooldown between API calls; letting an asynchronous backend
job (RemoteOps, scan) finish before polling its status; staging notifications.

---

### A11. Data Formation: not released, never emit

`data_formation` appears in existing workflows (328 actions in the corpus) but is not a released
action type. Do not generate it or copy it from an export. Rewrite it as a Variable action
(**A6**): put the value or JSON object in a variable's `value` and read it as
`{{local_var.<name>}}`. The Variable form of the "Generate UUID" idiom is in `building-blocks.md`
under **Data Formation: not released, never emit**, and in **B13** below.

---

### A12. HTTP Request (core, no integration)

**Purpose**: hit an arbitrary HTTP endpoint with full control over method, URL, headers, body,
auth, retry, SSL, proxy.

**Real shape (most generic, note `tag: "core_action"`, all integration fields null)**:

```json
{
  "type": "http_request",
  "tag": "core_action",
  "connection_id": null,
  "connection_name": null,
  "use_connection_name": false,
  "integration_id": null,
  "data": {
    "name": "Retrieve TOR Exit Nodes",
    "action_type": "http_request",
    "public_action_id": null,
    "method": "get",
    "url": "https://check.torproject.org/torbulkexitlist",
    "url_path": null,
    "url_prefix": null,
    "payload": null,
    "parameters": [],
    "retry_on_status_code": null,
    "retry_on_status_codes": [500],
    "ssl_verification": true,
    "timeout": 30,
    "headers": { "Content-Type": "application/json" },
    "use_authentication_data": false,
    "use_proxy": false,
    "redirect_follow": true,
    "continue_on_fail": false,
    "body_type": null
  }
}
```

**Method mix in active flows**: POST 1,962 (73%), GET 664, PUT 55, DELETE 13, PATCH 5.

**Top hostnames hit by core HTTP requests**: `slack.com` (Slack web API), `raw.githubusercontent.com`
(IOC list pulls), `api.virustotal.com`, `api.openai.com`, `check.torproject.org`,
`api.abuseipdb.com`, `api.dropboxapi.com`, `api.github.com`, `api.openai.com`.

**Reach for it when**: the endpoint is not behind a configured Hyperautomation integration, or
you want to inline-template the URL with `{{...}}`.

---

### A13. HTTP Request (integration-backed)

**Purpose**: same shape, but the URL, base, and authentication come from a connection
pre-configured in `Hyperautomation → Integrations`. 90% of HTTP requests in active flows.

**Real shape, SentinelOne integration (Create Firewall Rule)**:

```json
{
  "type": "http_request",
  "tag": "integration",
  "connection_id": null,
  "connection_name": "",
  "use_connection_name": false,
  "integration_id": null,
  "data": {
    "name": "Create Firewall Rule",
    "action_type": "http_request",
    "public_action_id": "20f22230-09df-4708-8b7d-0c1be1901bf5",
    "method": "post",
    "url": "{{Connection.protocol}}{{Connection.url}}<@/web/api/v2.1/firewall-control@>",
    "url_path": "/web/api/v2.1/firewall-control",
    "url_prefix": null,
    "payload": "{ \"data\": { ... }, \"filter\": { \"siteIds\": [ \"{{http-trigger.query_params.site}}\" ] } }",
    "headers": { "Content-Type": "application/json", "accept": "application/json" },
    "use_authentication_data": true,
    "ssl_verification": true,
    "timeout": 30,
    "retry_on_status_codes": [500],
    "redirect_follow": true,
    "continue_on_fail": false
  }
}
```

**Hard rule for generation**: when emitting integration actions for import, set
`connection_id: null`, `connection_name: ""`, `use_connection_name: false`,
`integration_id: null`. The console resolves them post-import from the user's connections.
**Keep `public_action_id`**, it identifies which packaged action this is. Look the right one up
in the action library with `python3 scripts/find_action.py <terms>`: it returns the
`public_action_id`, method, path, `url` and `payload` of every packaged action (3,690 across 226
integrations; see `action-library-index.md`). 71% of `http_request` steps in the usage corpus use
a packaged action, so reach for one before hand-rolling a URL.

**Reach for it when**: hitting any of S1, M365, Slack, Okta, Jira, ServiceNow, etc. via their
official integrations.

---

### A14. Send Email

**Purpose**: SMTP-out via the platform mailer. 99% of active uses send to **a single recipient**
(`list_1`).

**Real shape (HTML body with templated alert fields)**:

```json
{
  "type": "send_email",
  "tag": "core_action",
  "data": {
    "name": "Send Email",
    "action_type": "send_email",
    "subject": "Device Control Applied",
    "to": ["{{http-trigger.query_params.email}}"],
    "cc": [],
    "bcc": [],
    "reply_to": [],
    "mime_type": "text/html",
    "body": "<!DOCTYPE html><html>... {{http-trigger.query_params.serial}} ...</html>",
    "attachments": [],
    "continue_on_fail": false
  }
}
```

`mime_type`: `"text/plain"` or `"text/html"` (HTML is more common, analyst-friendly).
Recipients in `to`/`cc`/`bcc`/`reply_to` are arrays of strings (each element can be a literal
or a `{{...}}` expression).

**Attachments use `file_name` / `file_content` (NOT `name` / `content`)**:

```json
"attachments": [
  { "file_name": "report.csv", "file_content": "{{Function.BASE64_ENCODE(local_var.csv)}}" }
]
```

`file_content` is base64. Using `name`/`content` returns
`422 "Field required"` on `attachments.0.file_name` / `attachments.0.file_content`.

---

### A15. Snippet (call a reusable sub-workflow)

**Purpose**: invoke a reusable sub-workflow as a single action, so shared logic lives in one place
instead of being duplicated across flows. Full authoring + calling + lifecycle: `references/snippets.md`.

**Calling node is `snippet_20`** (not `snippet`). Static call, pinned to a version:

```json
{
  "type": "snippet_20", "tag": "core_action",
  "snippet_workflow_id": "<snippet id>", "snippet_version_id": "<version>",
  "data": {
    "name": "Isolate Device", "action_type": "snippet_20",
    "inputs": "{\"Singularity-ID\":\"{{singularity-response-trigger.data.id}}\"}",
    "use_latest_snippet_version": false, "is_dynamic": false,
    "dynamic_snippet_name": "Isolate Device"
  }
}
```

- `data.inputs` is a JSON **string** mapping the snippet's input params to parent references.
- `use_latest_snippet_version: true` auto-tracks the snippet's newest published version.
- **Dynamic dispatch:** set `is_dynamic: true` and `dynamic_snippet_name` to a mustache expression
  (e.g. `"{{response-decision.data}}"`) to route to whichever snippet that name resolves to at
  runtime. All candidate snippets must share one input contract. See `references/snippets.md` and
  the autonomous-SOC pattern in `references/autonomous-soc-template.md`.
- Bindings survive export as `snippet_workflow_id` / `snippet_version_id`; resolve them with
  `GET /workflow-actions/snippets-versions/{workflowId}/{versionId}?query={}`.

**Authoring a snippet** uses `snippet_trigger` (inputs) + `snippet_output` (returns), see
`references/snippets.md` for the node shapes and the import rules.

---

### A16. Wait for Slack

**Purpose**: pause until an analyst clicks a Slack interactive button on a previously-posted
message, or until the timeout elapses.

**Real shape**:

```json
{
  "type": "wait_for_slack",
  "tag": "core_action",
  "data": {
    "name": "Wait for Slack",
    "action_type": "wait_for_slack",
    "message_ts": "{{ask-for-disconnect.body.ts}}",
    "time_unit": "minutes",
    "value": 1
  }
}
```

`message_ts` is the Slack message timestamp returned by the prior `chat.postMessage` HTTP
request, the wait correlates the analyst's button click back to that specific message.

**References on resume**: `{{wait-for-slack.body.actions[0].value}}` (button payload),
`{{wait-for-slack.timeout}}` (true if no click before timeout).

---

### A17. Create Interaction & Wait for Interaction (in-console approval)

**Purpose**: built-in approval gate using a Hyperautomation-native interaction (no Slack
required).

**Create**:

```json
{
  "type": "create_interaction",
  "tag": "core_action",
  "data": {
    "name": "Create Wait on User Creation",
    "action_type": "create_interaction",
    "interaction_type": "choice",
    "options": ["user-creation"],
    "form_schema": null
  }
}
```

**Wait**:

```json
{
  "type": "wait_for_interaction",
  "tag": "core_action",
  "data": {
    "name": "Wait For Interaction",
    "action_type": "wait_for_interaction",
    "identifier": "{{create-wait-on-user-creation.interaction_id}}",
    "time_unit": "hours",
    "time_value": 1,
    "expected_respondents": 1,
    "response_targets": null,
    "authentication_type": null
  }
}
```

**Reach for them when**: you want a built-in approval prompt rendered in the Hyperautomation
console. Slack is more popular in the corpus (115 wait_for_slack vs 7 wait_for_interaction).

**Form variant (S-26.2.6+).** Set `interaction_type: "form"` and populate `form_schema` to collect
structured multi-field input (text, number, JSON, email, date, time, checkbox) instead of a single
choice. The corpus predates this, so every mined example above is `choice` with
`form_schema: null`; do not read that as evidence forms are unsupported. Authoring rules, the
response schema, and the `Function.DEFAULT` guard that optional fields REQUIRE are in
`interaction-forms.md`. Canonical SOC placement (the form gates the remediation, after the AI
investigation) is in `autonomous-soc-template.md`.

---

### A18. Switch (multi-way branch, release 26.3.6)

**Purpose**: route one step into up to 20 named cases plus a Default branch, instead of chaining
Condition actions (A7). Typical use: handle alerts differently by severity, source or alert name.

**Rules that matter when composing**:

- Each case has its own condition (grouped form, same builder as Condition).
- Case names: at most 20 characters, unique, letters, numbers and spaces only.
- Evaluation: *First matching branch* or *All matching branches*. With all-match, several branches
  run, so do not put mutually destructive actions on overlapping cases.
- Default runs when no case matches. Point it at the safe route (escalate or note), never a
  destructive action.
- Downstream steps read `{{<switch-slug>.data.switch_cases_matches.<case-key>}}`, where the key is
  the case name in lowercase with spaces as hyphens (`High Sev` becomes `high-sev`). Renaming a case
  changes its key, so treat case names like variable names.

**Shape**: the confirmed part, and the three fields to copy from a console export, are in
`building-blocks.md` → **Switch**. Do not hand-write the evaluation-mode field, the Default branch
or the per-case `custom_handle`.

---

### A19. LLM (native AI step)

**Purpose**: summarise, classify, extract or choose inside the workflow, with no API key or
connection. It needs the Hyperautomation license, a positive Singularity Credits balance (every
run, including editor test runs, costs at least 1 credit) and LLM actions turned on for the
scope: they are off by default, an admin enables them per scope under Policy & Settings > AI
Management, and enablement does not inherit from account to site.

**Shape**: `type` and `action_type` `"llm"`; `data` holds `model` (a tier id read from the target
console), `prompt`, `response_format` (`off`, `auto` or `strict`) and `json_schema`. Full field
rules, tiers, output and limits are in `building-blocks.md` → **LLM**.

**Reach for it when**: a later step needs a decision (`strict` with an enum schema, then a
Condition with a safe default), structured fields pulled from free text (`strict` with an array),
or a human-readable summary for a note, email or ticket (`off`). Start on the Quick tier. Do not
loop it over a large collection, and chain two LLM steps only when the second needs data the
first could not see. Wire an error branch for a failed step (for example when credits run out).

---

## Section B, Composite Patterns (multi-action idioms)

These are the recurring sub-graphs that show up across many flows. Use them as ready-made
mini-templates.

---

### B1. Safe field access with `Function.DEFAULT` chaining

**Where**: 305 occurrences of `Function.DEFAULT` in expressions.

When a trigger field may not be present, fall back through a chain to a sentinel:

```json
{
  "name": "Alert Hash",
  "variables": [{
    "name": "alert-hash",
    "value": "{{Function.DEFAULT(Function.DEFAULT(singularity-response-trigger.data.process.file.sha256, singularity-response-trigger.data.process.file.sha1), \"no-hash\")}}"
  }]
}
```

Always pair with a Condition that branches on `{{local_var.alert-hash}} != "no-hash"` so the
"no-hash" path skips downstream enrichment.

---

### B2. Success / fail branch with status_code (canonical SOAR pattern)

**Where**: 79 conditions named "Get Response on Time", 92 named "Is File Suspicious in VT".

```mermaid
flowchart LR
    H["HTTP Request"] --> C{"Condition (status_code == 200)"}
    C -->|TRUE| S["Variable (success_note)"] --> SN["HTTP (Add Note #quot;Enriched#quot;)"]
    C -->|FALSE| F["Variable (fail_note)"] --> FN["HTTP (Add Note #quot;Enrichment failed#quot;)"]
```

Body of each condition:

```json
"conditions": [{ "input_value": "{{my-action.status_code}}", "compared_value": "200", "comparison_operator": "equals" }],
"conditions_relationship": "and"
```

This pattern shows up so often it's effectively the SOAR equivalent of a try/catch. Use it
after every external API call that the analyst needs receipts for.

---

### B3. Pagination loop with cursor + break

**Where**: 75 occurrences of "Set Default Cursor" / "Set Filtered Channels" / "Last Page" trio
across Slack channel-discovery flows.

```mermaid
flowchart TD
    V["Variable (cursor = #quot;#quot;)"] --> L
    subgraph L["Loop (while), inner block"]
        H["HTTP (List Page) using {{local_var.cursor}}"] --> N["Variable (cursor = next_cursor from response)"]
        N --> C{"Condition (cursor is empty?)"}
        C -->|TRUE| B["Break Loop"]
    end
```

The condition has NO false edge: the while loop re-runs the inner block automatically (see the warning below).

> Do NOT wire the condition's `FALSE` branch back to the
> top of the inner block. A `while` loop re-runs its inner subgraph automatically until a
> `break_loop` fires, so the terminating condition needs only its `TRUE → break_loop` edge; the
> `FALSE` branch is simply omitted. An explicit back-edge to an earlier action makes the importer
> reject the whole workflow with a generic `422 "Invalid workflow data"`.

Most-used cursor field in the corpus:
`{{list-channels.body.response_metadata.next_cursor}}`.

> **S1 list-endpoint pagination behaviour (`/web/api/v2.1/agents`):**
> `pagination.totalItems` is populated only on the **first** page (empty cursor) and returns `0`
> on later pages, for a true total, read it on page 1 or use the length of the gathered list.
> `nextCursor` is returned **already URL-encoded** (contains `%3D`); pass it straight into the
> next request's `cursor=` (do NOT wrap it in `Function.URL_ENCODE`). An empty `cursor=` returns
> page 1 cleanly, so seeding `cursor = ""` is safe.

---

### B4. Loop + APPEND to accumulate results

**Where**: 126 occurrences of `Function.APPEND`.

Inside a dynamic loop, build up a result list:

```json
{
  "name": "Accumulate Hits",
  "variables": [{
    "name": "all_hits",
    "value": "{{Function.APPEND(local_var.all_hits, loop.item)}}"
  }]
}
```

Always seed `all_hits` with `[]` in a Variable action **before** the loop, otherwise the first
APPEND has nothing to append to.

---

### B5. JQ filter for nested response shaping

**Where**: 186 occurrences of `Function.JQ`. Per `functions-reference.md`, store the JQ
expression in a Variable first to avoid escaping pain.

```text
Variable (jq_filter = ".data.matches[] | {host: .endpoint.name, count: .count}")
  ↓
Variable (filtered = "{{Function.JQ(my-pq.body, local_var.jq_filter)}}")
```

---

### B6. Add Note to Unified Alert (UAM GraphQL, observed twice in two flavors)

**Modern flavor (cleaner GraphQL)**:

```json
"payload": "{\n  \"query\": \"mutation AddAlertNote { addAlertNote(text: \\\"{{Function.HTML_ENCODE(local_var.note_body)}}\\\", alertId: \\\"{{singularity-response-trigger.data.id}}\\\") { data { alertId } } }\"\n}"
```

**alertTriggerActions wrapper flavor (common in existing flows)**:

```json
"payload": "{\n  \"query\": \"mutation AddNoteToAlert { alertTriggerActions(actions: [{ id: \\\"S1/alert/addNote\\\", payload: { note: { value: \\\"{{Function.HTML_ENCODE(local_var.note)}}\\\" } } }], filter: { or: [{ and: [{ fieldId: \\\"id\\\", stringEqual: { value: \\\"{{singularity-response-trigger.data.id}}\\\" } }] }] }) { ... on ActionsTriggered { actions { actionId success { id } failure { id } skip { id } } } } }\"\n}"
```

Always wrap the note text in `Function.HTML_ENCODE(...)`, observed 110 times. Without it, any
quote in the note body breaks the GraphQL string.

URL for both: `{{Connection.protocol}}{{Connection.url}}/web/api/v2.1/unifiedalerts/graphql`.
Method: `POST`. Headers: `{ "Content-Type": "application/json" }`.

**Prefer the modern flavor** for new flows.

---

### B7. SDL ingest single event (HEC)

Ingest goes to the **HEC collector on the regional ingest host**, bound to a Bearer connection
holding an **SDL Log Write Key**:

```json
{
  "method": "post",
  "url": "{HEC_INGEST_URL}/services/collector/event?isParsed=true",
  "payload": "{\n  \"dataSource.name\": \"my-source\",\n  \"dataSource.vendor\": \"my-vendor\",\n  \"dataSource.category\": \"security\",\n  \"event.type\": \"agent-last-active\",\n  \"site_id\": \"{{local_var.site_id}}\",\n  \"message\": \"Agent Data - Last Active\",\n  \"Hostname\": \"{{loop.item.computerName}}\",\n  \"LastActive\": \"{{loop.item.lastActiveDate}}\"\n}"
}
```

Set `use_authentication_data: true` and bind a connection whose Bearer credential is an **SDL Log
Write Key** for the target account or site. A Hyperautomation connection sends its credential
verbatim as `Authorization: Bearer <value>`, so this is a separate connection from the console-token
"SentinelOne SDL" one, not the same one reused. The write key returns `HTTP 200
{"text":"Success","code":0}`. The console token is not a reliable substitute: on some consoles it
returns `HTTP 400 {"text":"Missing S1-Scope header","code":5}` without an `S1-Scope` header and is
accepted with one, on others it returns `HTTP 403 {"text":"User token not allowed for this
endpoint","code":4}` either way. Use the write key in both cases. Send **no** `S1-Scope` header:
the key's scope is fixed at mint time and the header does not change where its events land.
(`/v1/alerts` on the same host is the opposite case: console token plus `S1-Scope`.)

The four `dataSource.*` / `event.type` / `site_id` fields are not optional decoration:
without them the event lands with a null source, so it has no attribution, renders poorly, and is
invisible to any `dataSource.name` filter or detection. Emit `event.type` as a FLAT dotted key,
a nested `event: {...}` object is dropped because `event` is HEC-reserved.

> **Deprecated endpoint.** Some existing flows POST to `/api/addEvents` on the V1 Scalyr/DataSet host
> (`xdr.<region>.sentinelone.net`), with a `session` + `events[]` envelope and a `ts` in
> nanoseconds since epoch (hence the `× 1000000000` you will see in those flows). That endpoint
> sunsets 2027-02-15. Recognise it when reading an existing workflow; never emit it in a new one.

---

### B8. PowerQuery from a workflow (LRQ)

**Read SDL from a workflow via LRQ, always.** Launch is async, so this is a two-step pattern:
`POST {{Connection.protocol}}{{Connection.url}}/sdl/v2/api/queries` to launch, then a poll loop on
`GET .../queries/{id}` echoing the `X-Dataset-Query-Forward-Tag` header. The full pattern,
including the mandatory 4xx gate and the JQ-with-defaults counter reads, is in `SKILL.md` under
"Running an SDL LRQ from an HA flow".

```json
{
  "method": "post",
  "url": "{{Connection.protocol}}{{Connection.url}}/sdl/v2/api/queries",
  "payload": "{\n  \"queryType\": \"PQ\",\n  \"tenant\": true,\n  \"startTime\": \"{{local_var.start}}\",\n  \"endTime\": \"{{local_var.end}}\",\n  \"queryPriority\": \"HIGH\",\n  \"pq\": { \"query\": \"{{local_var.pq_query}}\", \"resultType\": \"TABLE\" }\n}"
}
```

Bind the **SentinelOne SDL** connection (Bearer). The mgmt "SentinelOne" connection signs
`ApiToken` and the SDL query endpoints reject it with `HTTP 500 "Header must start with Bearer"`.

Build the PQ in a Variable first (multi-line PQ inside a JSON string is awful otherwise).

> **Deprecated endpoint.** Some existing flows POST to `/api/powerQuery` on the V1 host
> (`xdr.<region>.sentinelone.net`). It is synchronous, returns truncated results on large result
> sets, and sunsets 2027-02-15. Do not emit it.

---

### B9. Threat Intelligence IOC create

```json
{
  "method": "post",
  "url": "{{Connection.protocol}}{{Connection.url}}/web/api/v2.1/threat-intelligence/iocs",
  "payload": "{\n  \"data\": [{\n    \"externalId\": \"AbuseIPDB\",\n    \"source\": \"https://api.abuseipdb.com/api/v2/blacklist\",\n    \"type\": \"IPV4\",\n    \"value\": \"{{loop.item}}\",\n    \"originalRiskScore\": \"90\",\n    \"method\": \"EQUALS\",\n    \"name\": \"AbuseIPDB\",\n    \"description\": \"Blacklist from AbuseIPDB\",\n    \"category\": \"threats\",\n    \"validUntil\": \"{{Function.DELTA_NOW(-24)}}\",\n    \"creationTime\": \"{{Function.DATETIME_NOW()}}\"\n  }],\n  \"filter\": { \"accountIds\": [\"<account-or-site-id>\"] }\n}"
}
```

Choose `accountIds` for global IOCs, `siteIds` for per-site. Always set `validUntil` (use
`Function.DELTA_NOW(-N)` where N is hours from now, note negative N means *N hours forward*).

---

### B10. VirusTotal hash / IP / URL lookup

```json
{
  "method": "get",
  "url": "https://www.virustotal.com/api/v3/files/{{local_var.hash}}",
  "headers": { "x-apikey": "<api-key>", "Content-Type": "application/json" }
}
```

Variants: `/api/v3/ip_addresses/{{ip}}`, `/api/v3/urls/{{Function.BASE64_ENCODE(url)}}`.
Most flows then check `body.data.attributes.last_analysis_stats.malicious > 0` in a Condition.

---

### B11. Slack post + interactive wait + branch on choice

```mermaid
flowchart TD
    P["HTTP (chat.postMessage with Block Kit buttons)<br/>captures {{post.body.ts}}"]
    P --> W["Wait for Slack (message_ts = {{post.body.ts}}, value = 30 minutes)"]
    W --> BR
    subgraph BR[" "]
        T{"Condition (timeout?)"}
        T -->|TRUE| FB["fallback path"]
        T -->|FALSE| A{"Condition ({{wait-for-slack.body.actions[0].value}} == #quot;approve#quot;)"}
        A --> AY["..."]
        A -->|else| AN["..."]
    end
    BR --> D["HTTP (chat.delete the original message, observed 83 times)"]
```

The `chat.delete` cleanup is a recurring polish step in mature flows.

---

### B12. OpenAI summary of tool output

```json
{
  "method": "post",
  "url": "https://api.openai.com/v1/chat/completions",
  "headers": { "Authorization": "Bearer <key>", "Content-Type": "application/json" },
  "payload": "{ \"model\": \"gpt-3.5-turbo\", \"messages\": [{ \"role\": \"user\", \"content\": \"Summarise this for a SOC analyst: {{get-a-summary-of-all-behaviour-reports-for-a-file.body}}\" }] }"
}
```

Then assign `{{open-ai.body.choices[0].message.content}}` to a Variable and feed it into B6
(Add Note to Alert), observed verbatim in two production flows.

---

### B13. Generate UUID for correlation IDs

```json
{
  "type": "variable",
  "tag": "core_action",
  "data": {
    "name": "Generate UUID",
    "action_type": "variable",
    "variables": [
      {"name": "uuid", "value": "{{Function.SUBSTRING(Function.GENERATE_UUID4(), 6)}}", "should_use_as_output": false, "is_secret": false}
    ],
    "variables_scope": "local"
  }
}
```

Reference: `{{local_var.uuid}}`. Some existing flows do this with `data_formation`, which is not a
released action type; use the Variable form.

The `SUBSTRING(..., 6)` is a corpus convention, it trims the first 5 chars to keep the ID
shorter for human-readable channel names (Slack channel-name length cap).

---

### B14. Trigger an Agentic Investigation and act on the verdict

Purple AI Agentic Investigations are driven through the **SentinelOne GraphQL** integration's
packaged actions (`scripts/find_action.py agentic investigation`): **Trigger Agentic
Investigation** and **Get Agentic Investigation Summary** (status, verdict and report). Both POST
to `{{Connection.protocol}}{{Connection.url}}/web/api/v2.1/unifiedalerts/graphql`.

```mermaid
flowchart TD
    T["Singularity Response Trigger (alert) [A1]"] --> I["Trigger Agentic Investigation (SentinelOne GraphQL) [A13]"]
    I --> L
    subgraph L["Loop (while) + Delay [A8, A10]"]
        G["Get Agentic Investigation Summary [A13]"] --> C{"Condition: status complete [A7]"}
        C --> B["Break Loop [A9]"]
    end
    L --> S["Switch on the verdict (malicious / benign / Default) [A18]"]
```

Requires Agentic Investigations enabled on the account and a SentinelOne GraphQL connection. The
full investigate, decide and respond shape is in `autonomous-soc-template.md`.

### B15. Run a RemoteOps Data Collection script into the Data Lake

The packaged **Run Remote Script** action (`scripts/find_action.py run remote script`) posts to
`/web/api/v2.1/remote-scripts/execute` and its template defaults to
`"outputDestination": "SentinelCloud"`. For results the Data Lake can query, set
`"outputDestination": "SingularityXDR"`, `destinationProfileId` (a Data Export Profile the run's
account or site may use) and `singularityxdrKeyword`. `filter` is required next to `data`; pin each
batch with `filter.ids` and `filter.osTypes`.

```mermaid
flowchart TD
    T["Manual or scheduled trigger [A2/A3]"] --> G["POST remote-scripts/guardrails/check {data:{scriptId, agentIds}} [A13]"]
    G --> C{"Condition: data.requiresApproval [A7]"}
    C -->|else| R["stop for review"]
    C -->|false| L
    subgraph L["Loop over batches of at most 25 agent ids [A8]"]
        X["Run Remote Script (SingularityXDR + profile + keyword) [A13]"]
    end
    L --> D["Delay, then GET remote-scripts/status?parentTaskId=#lt;id#gt; [A10, A13]"]
    D --> P["PowerQuery: records per agent for task.parentId [B8]"]
```

Bind these HTTP actions to the **SentinelOne** (management API) connection, not the SentinelOne SDL
connection. Do not retry a timed-out execute: read the task status first. Task status does not prove
delivery, so close the loop with the PowerQuery check. Keep a scheduled version disabled until a
manual run passes. Delivery details and troubleshooting: `sdl-solutions/references/remoteops-to-sdl.md`.

---

## Section C, End-to-end SOAR Recipes

Each recipe is a known-good wiring of the Section A blocks plus Section B idioms. Use as
starting templates.

---

### C1. Alert → enrich-with-VT → add-note (the workhorse, ~100 active flows)

```mermaid
flowchart TD
    T["Singularity Response Trigger (severity ∈ HIGH/CRITICAL, EDR)"] --> V["Variable (alert-hash via DEFAULT chain) [B1]"]
    V --> C1{"Condition (alert-hash != #quot;no-hash#quot;)"}
    C1 -->|FALSE| N0["Variable (note = #quot;no hash#quot;)"] --> A0["HTTP add-note [B6]"]
    C1 -->|TRUE| VT["HTTP GET virustotal.com/api/v3/files/{hash} [B10]"]
    VT --> C2{"Condition (status == 200) [B2]"}
    C2 -->|TRUE| C3{"Condition (malicious #gt; 0)"}
    C3 -->|TRUE| N1["Variable (note = #quot;VT says malicious#quot;)"] --> A1["HTTP add-note"]
    C3 -->|FALSE| N2["Variable (note = #quot;VT clean#quot;)"] --> A2["HTTP add-note"]
    C2 -->|FALSE| N3["Variable (note = #quot;VT lookup failed#quot;)"] --> A3["HTTP add-note"]
```

---

### C2. Scheduled IOC ingest (TOR / AbuseIPDB / GitHub list → S1 TI)

```mermaid
flowchart TD
    T["Scheduled Trigger (daily 08:00) [A3]"] --> G["HTTP GET #lt;ioc-list-url#gt; [A12]"]
    G --> V["Variable (ioc_list = parsed lines)"]
    V --> L
    subgraph L["Loop (dynamic over local_var.ioc_list) [A8]"]
        P["HTTP POST /threat-intelligence/iocs [B9]<br/>with value = {{loop.item}}"]
    end
    L -->|after loop| E["Send Email #quot;IOC ingest summary#quot; [A14]"]
```

---

### C3. Webhook → device-control rule + analyst email

```mermaid
flowchart TD
    T["HTTP Trigger (POST/GET, dedup 180s) [A4]"] --> D["HTTP POST /web/api/v2.1/device-control [A13]<br/>with serial/site from {{http-trigger.query_params.*}}"]
    D --> E["Send Email confirmation [A14]"]
```

This recipe matches the "Create Device Control Rule" flow exactly, a complete, working
zero-trigger-input automation.

---

### C4. Manual investigation playbook (analyst-driven hunt)

```mermaid
flowchart TD
    T["Manual Trigger (dynamic, Hostname text input) [A2]"] --> P["HTTP POST PowerQuery (filter src.endpoint.name = ...) [B8]"]
    P --> V["Variable (rows = body.matches)"]
    V --> L
    subgraph L["Loop over local_var.rows [A8]"]
        S["Variable (build summary row) [A6]"] --> R["Variable (results = APPEND) [B4]"]
    end
    L -->|after loop| E["Send Email with HTML table [A14]"]
```

---

### C5. Approval gate via Slack (analyst confirms a remediation)

```mermaid
flowchart TD
    T["Singularity Response Trigger [A1]"] --> P["HTTP POST chat.postMessage (Block Kit Approve/Deny)"]
    P --> W["Wait for Slack (message_ts, 30 minutes) [A16]"]
    W --> BR
    subgraph BR[" "]
        C1{"Condition (timeout?)"}
        C1 -->|TRUE| N1["Variable (note #quot;no analyst response#quot;)"] --> A1["add-note"] --> END1["end"]
        C1 -->|FALSE| C2{"Condition (action.value == #quot;approve#quot;)"}
        C2 -->|TRUE| ISO["HTTP POST /agents/#lt;id#gt;/disable-network"] --> A2["add-note #quot;Isolated#quot;"]
        C2 -->|FALSE| N2["Variable (note #quot;Analyst denied#quot;)"] --> A3["add-note"]
    end
    BR --> D["HTTP POST chat.delete [B11]"]
```

---

### C6. Periodic posture report (UEBA-style)

```mermaid
flowchart TD
    T["Scheduled Trigger (interval, every 6 hours) [A3]"] --> P["HTTP POST PowerQuery (logon counts per user) [B8]"]
    P --> V["Variable (rows = MAP_TABLE(columns, matches))"]
    V --> A["HTTP POST addEvents → SDL (one event per row) [B7]"]
    A --> E["Send Email #quot;UEBA snapshot uploaded#quot; [A14]"]
```

This is the shape of the "UEBA - User Baselines" active flow.

---

## Section D, Decision Matrix (use case → blocks)

| Use case | Trigger | Body | Notes |
|----------|---------|------|-------|
| Auto-enrich every EDR alert | A1 | B1 + B10 + B6 | C1 |
| Daily IOC sync from OSINT | A3 | A12 + A8 + B9 | C2 |
| Build ChatOps from external system | A4 | A13 + A14 | C3 |
| Analyst-initiated hunt with form | A2 | B8 + A8 + A14 | C4 |
| Two-step approval before isolate | A1 | B11 + A13 | C5 |
| Periodic UEBA snapshot to SDL | A3 | B8 + B7 + A14 | C6 |
| Phishing inbox triage | A5 | A12 (URL defang) + B6 | rare |
| Backstop for failing API call | any | A12 + A7 (status_code) + A6 + B6 | B2 |
| Page through paginated API | any | A6 + A8 (while) + A7 + A9 | B3 |
| Free-text summary of evidence | any | A19 (`llm`, `off`) + B6 | prefer the native LLM step over B12 |
| Route by severity, source or alert name | any | A18 (Switch) | replaces chained A7 conditions |
| AI verdict, then automated response | A1 | B14 + A18 | Agentic Investigation via GraphQL |
| Fleet inventory script to the Data Lake | A2 / A3 | B15 + A8 + B8 | guardrail check first; batches of 25 or fewer |

---

## Section E, Anti-patterns (paid-for in production)

### E1. Multi-variable with cross-references in one Variable action

Already enshrined in `building-blocks.md` and `SKILL.md`. The corpus confirms: every multi-var
Variable action that *does* work uses **independent** values (literals, trigger fields, or
external action outputs, never another local_var defined in the same action).

### E2. Forgetting `Function.HTML_ENCODE` on note bodies

110 active flows wrap note text in `HTML_ENCODE`. Flows that don't fail the
moment the note contains a quote, ampersand, or angle bracket. Wrap, always.

### E3. Hard-coding site IDs in IOC create

The corpus has IOC payloads with literal `accountIds: ["<account-id>"]`, fine for
single-tenant flows, broken on transfer. Prefer:

- Pull from a Variable (set up-front from a Manual Trigger / Webhook param), or
- Pull from `singularity-response-trigger.data.scopeId` if the alert carries it.

### E4. `compared_value` shaped wrong for `in` operator

`comparison_operator: "in"` requires `compared_value` to be a **JSON-encoded string of an
array**, not a raw array. The one in-operator usage in the corpus uses
`"[\"HIGH\",\"CRITICAL\"]"` style. Don't write `["HIGH","CRITICAL"]` directly.

### E5. Snippet authoring/calling errors (import 422 with no field named)

- Call a snippet with a **`snippet_20`** node bound via `snippet_workflow_id` + `snippet_version_id`
  (these persist through export). Do NOT use type `"snippet"` and do NOT embed the snippet's inner
  actions into the parent, embedding orphans a node.
- Authoring a snippet: `export_id 0` must be a real body action, not the `snippet_trigger`;
  `snippet_output` values must be non-empty (a bare `{{slug.}}` imports but is invalid at runtime,
  use a literal or a real `{{slug.field}}`); the workflow name must not contain parentheses `()`.
  Full detail: `references/snippets.md`.

### E6. Forgetting `parent_action` on inner loop steps

Every action inside a loop must set `"parent_action": <loop_export_id>`. The validator catches
this at import time, but only after the user has gone through the warning dialog. Set it as
you generate.

### E7. Dropping `retry_on_status_codes` on external calls

The active corpus uses `retry_on_status_codes: [500]` on most integration HTTP requests,
cheap insurance against transient backend hiccups. Mirror this default for any external API
call.

### E8. Importing with a Service User token and not publishing

The Hyperautomation API has no endpoint to transfer workflow ownership. A workflow imported
with a Service User token is hidden from people in the UI until it is published to a Shared
Draft. Prefer a personal Console User API token for `S1_CONSOLE_API_TOKEN`, or publish the
workflow after the import. (Repeated here because it's the #1 cause of "where did my workflow
go?" support tickets.)

### E9. Emitting `data_formation`

It is not a released action type, even though some existing flows carry it and some consoles still import it. Use a
Variable action (A6, B13).

### E10. On-demand activity trigger

`"event_type": "activity"` with `run_automatically: false` imports but never runs: on-demand runs
start from an alert or vulnerability page, and activities have none. Activity groups are always
`run_automatically: true`.

### E11. Chaining Condition actions for a multi-way choice

Three or four nested Conditions to route by severity or source are hard to read and easy to
mis-wire. Use one Switch (A18) with a Default branch.

---

## Function frequency cheat-sheet (top 30 from active flows)

Use this as a hint of which functions you'll *actually* need vs. the long-tail.

| Function | Count | One-liner |
|----------|------:|-----------|
| `DEFAULT` | 305 | safe field access / fallback chains (B1) |
| `ACCESS_LIST_ITEM` | 192 | pull index from JQ result |
| `LENGTH` | 187 | array/string length for conditions |
| `JQ` | 186 | shape JSON without nesting more actions (B5) |
| `APPEND` | 126 | accumulate inside a loop (B4) |
| `HTML_ENCODE` | 110 | quote-safe note bodies (B6, E2) |
| `FLATTEN_ARRAY` | 90 | unnest nested arrays |
| `FILTER_OBJECTS` | 83 | filter array by key=value |
| `SUBSTRING` | 79 | trim a UUID, take a prefix/suffix |
| `DATETIME_NOW` | 75 | timestamp for IOCs / SDL events |
| `STRING` | 52 | force value to string |
| `REPLACE` | 50 | swap substrings |
| `DELTA_NOW` | 33 | time math from now |
| `LOWER` | 28 | normalize case for comparisons |
| `ADD` | 26 | arithmetic |
| `REGEX_REPLACE` | 25 | sanitize / mask values |
| `GET_WORKFLOW_NAME` | 24 | self-referential metadata for notes |
| `DATETIME_TO_EPOCH` | 23 | seconds-since-epoch (× 1e9 for SDL nanos, B7) |
| `FORMATTED_DATE` | 21 | human-friendly timestamps |
| `GET_MANAGEMENT_URL` | 19 | build console deep-links |
| `DATETIME_TO_MS` | 17 | milliseconds for ts fields |
| `UNION` | 17 | merge two lists |
| `MUL` | 16 | nano-timestamps, percent math |
| `GET_EXECUTION_ID` | 15 | self-id for run-correlation notes |
| `MATCH_REGEX` | 15 | true/false on regex match |
| `EXTRACT_IPS` | 14 | pull IPs from free text |
| `REGEX_EXTRACT` | 14 | pull a substring by pattern |
| `PARSE_JSON` | 12 | string → object before access |
| `WORKFLOW_LINK` | 10 | self-link for analyst notes |
| `BASE64_DECODE_AS_BYTES` | 10 | binary handling |

Anything below count 10 is genuinely long-tail; reach for it only when nothing above will do.

---

## What's NOT in the corpus (don't invent these)

- `loop_type: "fixed"` is rare in the corpus (0 of 498 active loops) but works: it runs exactly
  `number_of_iterations` times and a `break_loop` ends it early. Use it for a
  hard cap on a poll or batch loop; use `dynamic` to iterate over an array. See
  `expressions-gotchas.md` section 12.
- `condition_type: "simple"`, also unused (0 of 1,697). Always `multi`.
- Inline OAuth flows, the corpus relies on integration connections to handle auth. Don't try
  to hand-roll OAuth in core HTTP requests; configure an integration.
- Synchronous fan-out, `is_parallel: true` on loops is rare. Default to `false` to respect
  external API rate limits.
