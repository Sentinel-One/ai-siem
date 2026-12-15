# Building Blocks Reference

Complete data payloads for every action type in SentinelOne Hyperautomation.

> **See also**: `building-blocks-catalog.md`, same atoms, organized by *when to reach for
> them*, with composite patterns (success/fail branch, pagination loop, hash enrichment),
> end-to-end SOAR recipes, and anti-patterns. Mined from 1,205 production workflows.
> Use this file (`building-blocks.md`) for the field-by-field schema; use the catalog when
> you need to *compose* a workflow.

---

## TRIGGERS

### Manual Trigger (static: no user input)

```json
{
  "type": "manual_trigger",
  "tag": "core_action",
  "connection_id": null,
  "connection_name": null,
  "use_connection_name": false,
  "integration_id": null,
  "data": {
    "name": "Manual Trigger",
    "action_type": "manual_trigger",
    "trigger_type": "static",
    "dynamic_properties": {},
    "static_payload": "{}"
  },
  "state": "active",
  "description": null,
  "client_data": { "position": {"x": 0, "y": 0}, "dimensions": {"width": 256, "height": 100}, "collapsed": false },
  "snippet_workflow_id": null,
  "snippet_version_id": null
}
```

### Manual Trigger (dynamic: prompts user for input)

```json
{
  "type": "manual_trigger",
  "tag": "core_action",
  "connection_id": null,
  "connection_name": null,
  "use_connection_name": false,
  "integration_id": null,
  "data": {
    "name": "Manual Trigger",
    "action_type": "manual_trigger",
    "trigger_type": "dynamic",
    "dynamic_properties": {
      "AssetName": {
        "title": "",
        "description": "Enter the asset name to investigate",
        "index": 0,
        "type": "text",
        "validation": { "required": true, "min_length": null, "max_length": null }
      }
    },
    "static_payload": "{}"
  }
}
```

Input types: `"text"`, `"number"`, `"json"`, `"email"`, `"date"`, `"time"`, `"checkbox"`
Reference: `{{manual-trigger.data.AssetName}}`

### Scheduled Trigger

```json
{
  "type": "scheduled_trigger",
  "tag": "core_action",
  "data": {
    "name": "Scheduled Trigger",
    "action_type": "scheduled_trigger",
    "schedule_method": "weekly",
    "until": null,
    "max_runs": 1,
    "schedule_value": [
      {
        "schedule_method": "weekly",
        "minute": 0,
        "hour": 18,
        "tz": "Europe/Rome",
        "week_day": 2
      }
    ],
    "start_at": null,
    "start_at_method": "immediately",
    "ends_on": "never"
  }
}
```

`week_day`: 0=Sunday, 1=Monday, 2=Tuesday, 3=Wednesday, 4=Thursday, 5=Friday, 6=Saturday
`schedule_method` options: `"daily"`, `"weekly"`, `"monthly"`, `"interval"`

### HTTP Trigger (Webhook)

```json
{
  "type": "http_trigger",
  "tag": "core_action",
  "data": {
    "name": "HTTP Trigger",
    "action_type": "http_trigger",
    "url_identifier": "97ab0444-6f32-493b-b761-30970291414d",
    "supported_methods": { "get": true, "post": true },
    "response_status_code": 200,
    "response_body": "{\"Status\": \"OK\"}",
    "response_content_type": "application/json",
    "response_headers": {},
    "include_headers": true,
    "allow_empty_request_body": true
  }
}
```

Reference incoming data: `{{http-trigger.body.someField}}`

### Singularity Response Trigger

```json
{
  "type": "singularity_response_trigger",
  "tag": "core_action",
  "data": {
    "name": "Singularity Response Trigger",
    "action_type": "singularity_response_trigger",
    "filter_groups": [
      {
        "condition": {
          "operator": "and",
          "conditions": [
            {
              "input_value": "severity",
              "compared_value": "[\"HIGH\",\"CRITICAL\"]",
              "comparison_operator": "in"
            },
            {
              "input_value": "detectionSource.product",
              "compared_value": "[\"EDR\"]",
              "comparison_operator": "in"
            }
          ]
        },
        "is_disabled": false,
        "run_automatically": false,
        "event_type": "alert",
        "event_subtypes": ["CREATE"]
      }
    ]
  }
}
```

`event_type` options (count in active corpus): `"alert"` (406), `"misconfiguration"` (15),
`"vulnerability"` (10), `"activity"` (3).
`event_subtypes` options: `"CREATE"` (434), `"UPDATE"` (26).

**Case events.** `"event_type": "incident"` triggers on Case Management cases (the console shows
it as Case). Use `"event_subtypes": ["CREATE"]` to run when a case is created. Each filter group
needs at least one condition; a group with an empty condition imports, then activation returns
400 `requires_configuration`. The condition's `input_value` is a case field, for example
`{"input_value": "name", "comparison_operator": "contains", "compared_value": "<text>"}`.
The trigger data for a case:

- `{{singularity-response-trigger.data.id}}`: case id
- `{{singularity-response-trigger.data.publicId}}`, `.name`, `.status`, `.severity`, `.analystVerdict`
- `{{singularity-response-trigger.data.assignee}}`, `.caseScopeLevel`, `.scope`
- `{{singularity-response-trigger.data.alertsAdded}}`, `.alertsRemoved`, `.assetsAdded`, `.assetsRemoved`
- `{{singularity-response-trigger.data.createdAt}}`, `.lastModifiedAt`

A run appears on the case timeline as activity 22006 "Hyperautomation action executed on case",
once when it starts and once with the result. Case writes from the workflow go through the cases
GraphQL API (see `api-integration.md`, "Case write-backs").

**Activity triggers are automatic only.** An on-demand run (`run_automatically: false`) is
started from the record's page, which exists for alerts and vulnerabilities but not for
activities. The console UI only offers an automatic activity trigger. The import API still
accepts `"event_type": "activity"` with `run_automatically: false`, and the flow then never runs.
Always emit `run_automatically: true` for an `activity` group.

> **`compared_value` format trap**: when `comparison_operator` is `"in"`, `compared_value` must
> be a **JSON-encoded string of an array** (e.g. `"[\"HIGH\",\"CRITICAL\"]"`), not a raw JSON
> array. Every active production flow uses this string-encoded format.
Common trigger data references:

- `{{singularity-response-trigger.data.id}}`: alert ID
- `{{singularity-response-trigger.data.name}}`: alert name
- `{{singularity-response-trigger.data.severity}}`: severity
- `{{singularity-response-trigger.data.asset.name}}`: asset/hostname
- `{{singularity-response-trigger.data.asset.agentUuid}}`: agent UUID
- `{{singularity-response-trigger.data.process.file.sha1}}`: file SHA1
- `{{singularity-response-trigger.data.process.file.sha256}}`: file SHA256
- `{{singularity-response-trigger.data.detectionSource.product}}`: product (EDR, STAR, CWS...)
- `{{singularity-response-trigger.data.externalId}}`: threat external ID
- `{{singularity-response-trigger.data.indicators[0].id}}`: first indicator ID
- `{{singularity-response-trigger.data.indicators[0].eventTime}}`: first indicator event time

### Email Trigger

```json
{
  "type": "email_trigger",
  "tag": "core_action",
  "data": {
    "name": "Email Trigger",
    "action_type": "email_trigger"
    /* connection details configured in console */
  }
}
```

Reference: `{{email-trigger.body}}`, `{{email-trigger.subject}}`

---

## CORE ACTIONS

### Variable

```json
{
  "type": "variable",
  "tag": "core_action",
  "data": {
    "name": "My Variables",
    "action_type": "variable",
    "variables": [
      {
        "name": "myVar",
        "value": "someValue or {{expression}}",
        "should_use_as_output": false,
        "is_secret": false
      },
      {
        "name": "emptyArray",
        "value": "[]",
        "should_use_as_output": false,
        "is_secret": false
      }
    ],
    "variables_scope": "local",
    "expire_in_unit": null,
    "expire_in_value": null,
    "expire_method": null,
    "workflows_acl": null
  }
}
```

`variables_scope`: `"local"` (default) or `"global"`
Reference: `{{local_var.myVar}}` or `{{global_var.myVar}}`
`should_use_as_output: true` exposes the variable as a workflow-level output (visible in the
execution detail and consumable by parent workflows).
`is_secret: true` redacts the value from the UI / execution logs (useful for tokens).
`expire_in_unit` / `expire_in_value` / `expire_method` are only used for global variables that
should TTL out; leave null for local.

> **HARD RULE: one variable per action when referencing other local variables**
>
> All entries in a single Variable action's `variables` array are evaluated simultaneously, not
> sequentially. If variable B's value references `{{local_var.A}}` and A is defined in the same
> action, A will be unresolved at evaluation time and B will silently receive an empty/null value.
>
> **Rule**: if any variable's value references a local variable defined elsewhere in the same
> workflow, give each such variable its own dedicated Variable action.
>
> ❌ **Wrong**: `fullPath` silently resolves to empty because `baseUrl` is not yet available:
>
> ```json
> {
>   "name": "Set Vars",
>   "action_type": "variable",
>   "variables": [
>     { "name": "baseUrl", "value": "https://api.example.com", "is_secret": false },
>     { "name": "fullPath", "value": "{{local_var.baseUrl}}/v1/alerts", "is_secret": false }
>   ],
>   "variables_scope": "local"
> }
> ```
>
> ✅ **Right**: two separate actions, each with one variable:
>
> ```json
> {
>   "name": "Set Base URL",
>   "action_type": "variable",
>   "variables": [
>     { "name": "baseUrl", "value": "https://api.example.com", "is_secret": false }
>   ],
>   "variables_scope": "local"
> }
> ```
>
> *(connected_to → next action)*
>
> ```json
> {
>   "name": "Set Full Path",
>   "action_type": "variable",
>   "variables": [
>     { "name": "fullPath", "value": "{{local_var.baseUrl}}/v1/alerts", "is_secret": false }
>   ],
>   "variables_scope": "local"
> }
> ```
>
> **Exception**: grouping multiple variables in a single action is fine when none of their values
> reference each other or any other `local_var` defined in this workflow (e.g., all values are
> literals, trigger fields, or external action outputs).

### Loop (dynamic: iterates over an array)

```json
{
  "type": "loop",
  "tag": "core_action",
  "data": {
    "name": "Loop Items",
    "action_type": "loop",
    "loop_type": "dynamic",
    "number_of_iterations": 5,
    "object_to_iterate": "{{local_var.myArray}}",
    "is_parallel": false
  }
}
```

Current item reference: `{{loop-items.item}}` or `{{loop-items.item.fieldName}}`
Current index: `{{loop-items.index}}`
Connect loop to first inner action using `custom_handle: "inner"`.
Actions inside the loop have `"parent_action": <loop_export_id>`.

### Loop (while: indefinite, until Break)

```json
{
  "type": "loop",
  "tag": "core_action",
  "data": {
    "name": "While Loop",
    "action_type": "loop",
    "loop_type": "while",
    "number_of_iterations": 1,
    "object_to_iterate": null,
    "is_parallel": false
  }
}
```

### Loop (fixed: runs N times)

```json
{
  "type": "loop",
  "tag": "core_action",
  "data": {
    "name": "Fixed Loop",
    "action_type": "loop",
    "loop_type": "fixed",
    "number_of_iterations": 10,
    "object_to_iterate": null,
    "is_parallel": false
  }
}
```

### Condition

See workflow-schema.md for simple vs. multi style details.

```json
{
  "type": "condition",
  "tag": "core_action",
  "data": {
    "name": "Is Success",
    "action_type": "condition",
    "condition_type": "multi",
    "condition": null,
    "conditions": [
      {
        "input_value": "{{my-action.status_code}}",
        "compared_value": "200",
        "comparison_operator": "equals"
      }
    ],
    "conditions_relationship": "and"
  }
}
```

Operators (with usage counts in active corpus):
`"equals"` (1,105), `"not_equals"` (271), `"greater_than_or_equals"` (194), `"greater_than"`
(168), `"contains"` (34), `"in"` (1), `"less_than_or_equals"` (1), `"less_than"` (1).
`"not_contains"` imports and runs (verified live). Import also accepts `"exists"`, `"not_exists"`, `"updated"` and `"contains_one_of"`, but the console UI rejects `exists` (see `validation-rules.md` → Condition rules). NOT accepted: `"is_empty"` and `"is_not_empty"` (import fails with HTTP 422, verified live 2026-10-08). The console UI also requires a non-empty compared value, so `"not_equals"` against `""` shows as invalid. Test for non-empty against a sentinel instead (see `validation-rules.md`).

> **`condition_type` is universally `"multi"`** in active flows (1,697 of 1,697). Always emit
> multi, even for a single comparison.
>
> **For `comparison_operator: "in"`**, encode `compared_value` as a JSON string of an array
> (e.g. `"[\"HIGH\",\"CRITICAL\"]"`), not a raw array.

### Switch (multi-branch, release 26.3.6)

Routes a workflow into several branches from one step, instead of chaining Condition actions.
Use it for "handle alerts differently by severity or source" and any other multi-way choice.

What the product guarantees (release 26.3.6 notes and the HA team announcement, 2026-11-05):

- **Cases:** 1 to 20. Each case has a name and its own condition, built with the same condition
  builder as Condition, including several condition groups. Case names are at most 20
  characters, unique, and contain only letters, numbers and spaces. Order matters.
- **Evaluation mode:** *First matching branch* (cases in order, take the first true one) or *All
  matching branches* (take every true case).
- **Default branch:** always present; runs when no case matches.
- **Output:** `switch_cases_matches`, an object mapping each case to `true` / `false`. The key is
  the case name in lowercase with spaces replaced by hyphens (`Case 1` becomes `case-1`), so
  renaming a case changes its key. Read it downstream as
  `{{<switch-slug>.data.switch_cases_matches.case-1}}`.
- **Execution view:** the branches that ran are highlighted on the canvas.

JSON, as far as it is confirmed. The start of the action input is visible in the release notes:

```json
{
  "type": "switch",
  "action_type": "switch",
  "switch_cases": [
    {
      "id": "<uuid>",
      "label": "Case 1",
      "condition": {
        "operator": "and",
        "conditions": [
          {
            "operator": "and",
            "conditions": [
              {"input_value": "{{manual-trigger.data.something}}", "compared_value": "1", "comparison_operator": "equals"}
            ]
          }
        ]
      }
    }
  ]
}
```

A case's `condition` is the grouped form (an outer `operator` with condition groups inside), not
the flat `conditions` / `conditions_relationship` form of a Condition action. **Not yet confirmed
from an export:** the field that holds the evaluation mode, how the Default branch is represented,
and the `connected_to[].custom_handle` value that ties each case to its downstream action
(Condition uses `"true"` / `"false"`). Until those are confirmed, build the Switch in the console,
export the workflow and copy its shape; do not guess those three fields.

### Delay

```json
{
  "type": "delay",
  "tag": "core_action",
  "data": {
    "name": "Delay",
    "action_type": "delay",
    "time_unit": "seconds",
    "value": 20
  }
}
```

`time_unit` options: `"seconds"`, `"minutes"`, `"hours"`

### Break Loop

```json
{
  "type": "break_loop",
  "tag": "core_action",
  "data": {
    "name": "Break Loop",
    "action_type": "break_loop"
  }
}
```

Must have `"parent_action": <loop_export_id>`. `"connected_to": []`.

### Send Email

```json
{
  "type": "send_email",
  "tag": "core_action",
  "data": {
    "name": "Send Email",
    "action_type": "send_email",
    "subject": "Alert: {{singularity-response-trigger.data.name}}",
    "to": ["recipient@example.com"],
    "cc": [],
    "bcc": [],
    "reply_to": [],
    "mime_type": "text/plain",
    "body": "Alert details: {{singularity-response-trigger.data.description}}",
    "attachments": [],
    "continue_on_fail": false
  }
}
```

Mail delivery is per console. Measured 2026-10-09: on one console the action sent the mail
(run `Completed`); on a mail-sandboxed console it failed with SES `MessageRejected`
(`Email address is not verified ... no-reply@sentinelone.net, <recipient>`), which errors the whole run. With
`continue_on_fail: true` the same run finished `CompletedWithErrors` and continued past the step.

`mime_type`: `"text/plain"` or `"text/html"`. HTML is more common in active flows (analyst-
friendly tables, embedded SentinelOne logo banner).
For attachments, use the keys **`file_name`** and **`file_content`** (NOT `name`/`content`):
`"attachments": [{"file_name": "report.csv", "file_content": "{{local_var.csvB64}}"}]`.
`file_content` is base64-encoded, `{{Function.BASE64_ENCODE(local_var.csv)}}` for plain text, or
`{{Function.COMPRESS(...)}}` for a zip.

> **Confirmed 2026-06-11 (live import):** using `name`/`content` fails import with
> `422 "Field required"` on `attachments.0.file_name` and `attachments.0.file_content`.
> The send_email attachment object keys are `file_name` and `file_content`.

99% of active flows send to a single recipient. `to` and friends are arrays of strings; each
element can be a literal or a `{{...}}` expression.

### Data Formation: not GA, never emit

`data_formation` never reached GA (Hyperautomation team, #ask-hyperautomation-team, 2026-11-05). Old workflows on some consoles still carry it, and an import may accept it, but it is
not in the product: do not generate it and do not copy it from an exported flow. Rewrite any
`data_formation` step you meet as a **Variable** action.

The common "Generate UUID" case as a Variable:

```json
{
  "type": "variable",
  "tag": "core_action",
  "data": {
    "name": "Generate UUID",
    "action_type": "variable",
    "variables": [
      {
        "name": "uuid",
        "value": "{{Function.SUBSTRING(Function.GENERATE_UUID4(), 6)}}",
        "should_use_as_output": false,
        "is_secret": false
      }
    ],
    "variables_scope": "local",
    "expire_in_unit": null,
    "expire_in_value": null,
    "expire_method": null,
    "workflows_acl": null
  }
}
```

Reference it as `{{local_var.uuid}}`. To build a structured object (a Slack channel-config dict, a
note body, an event for SDL ingest), put the JSON in a variable's `value`; variables holding JSON
are stored already parsed (see `functions-reference.md`).

### HTTP Request (core: no integration)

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
    "url": "https://raw.githubusercontent.com/example/file.txt",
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
    "proxy_user": null,
    "proxy_password": null,
    "proxy_host": null,
    "proxy_port": null,
    "redirect_follow": true,
    "continue_on_fail": false,
    "body_type": null
  }
}
```

`method` (count in active corpus): `"post"` (1,962), `"get"` (664), `"put"` (55),
`"delete"` (13), `"patch"` (5).
Reference response: `{{action-slug.body}}`, `{{action-slug.status_code}}`,
`{{action-slug.headers}}`.

**Defaults observed in the active corpus** (cargo-cult these unless you have a reason not to):

- `retry_on_status_codes: [500]`: cheap insurance against transient backend hiccups.
- `timeout: 30` (seconds).
- `ssl_verification: true`.
- `redirect_follow: true`.
- `continue_on_fail: false`: let the workflow fail loudly on a bad call.
- `body_type: null` (raw payload string). Set to `"form"`/`"multipart"` if the upstream
  requires `application/x-www-form-urlencoded` or `multipart/form-data`.

### HTTP Request (integration-backed)

Same as above but:

- `"tag": "integration"`
- `"connection_id": null` (set to null for import; user configures)
- `"connection_name": ""`
- `"integration_id": null` (set to null for import)
- `"public_action_id": "<uuid>"` (from the action library: `scripts/find_action.py`)
- URL uses `{{Connection.protocol}}{{Connection.url}}/path/to/api`

When generating workflows for import, always set `connection_id`, `connection_name`,
and `integration_id` to null/""; these are resolved from the user's configured connections.

### URL pattern for integration-backed SentinelOne actions

```json
"url": "{{Connection.protocol}}{{Connection.url}}/web/api/v2.1/<endpoint>"
```

### Snippet (call a reusable sub-workflow)

The calling node type is **`snippet_20`**, not `snippet` (see `building-blocks-catalog.md` A15 and `snippets.md`). A bare `"type": "snippet"` appears in older exported flows; do not generate it for new workflows.

```json
{
  "type": "snippet_20",
  "tag": "core_action",
  "snippet_workflow_id": "<snippet id>",
  "snippet_version_id": "<version>",
  "data": {
    "name": "My Snippet",
    "action_type": "snippet_20",
    "inputs": "{\"Param\":\"{{some-action.value}}\"}",
    "use_latest_snippet_version": false,
    "is_dynamic": false,
    "dynamic_snippet_name": "My Snippet"
  }
}
```

Snippets are reusable groups of actions. `data.inputs` is a JSON string mapping the snippet's input parameters to parent references; `use_latest_snippet_version: true` auto-tracks the newest published version. Connect it like any ordinary action (`custom_handle: null`); `custom_handle: "inner"` is only for a loop's first inner action. Authoring a snippet uses `snippet_trigger` + `snippet_output` nodes; full authoring, calling, and lifecycle detail lives in `snippets.md`.

### Create Interaction

Two flavours: `choice` (button/option links) and `form` (structured multi-field input, from
S-26.2.6). **Full behaviour, limits, response schema and traps live in `interaction-forms.md`.**

**Choice:**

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

**Form:**

```json
{
  "type": "create_interaction",
  "tag": "core_action",
  "data": {
    "name": "Remediation Approval Form",
    "action_type": "create_interaction",
    "interaction_type": "form",
    "options": ["Approve", "Dismiss"],
    "form_schema": {
      "ticket_number": {
        "title": "Ticket reference",
        "description": "Helper text shown under the field",
        "index": 0,
        "type": "text",
        "validation": { "required": true, "min_length": null, "max_length": null },
        "options": null
      }
    }
  }
}
```

`form_schema` mirrors the manual trigger's `dynamic_properties` shape, same seven input types:
`text`, `number`, `json`, `email`, `date`, `time`, `checkbox`. No file upload. The schema KEY is
the response key; `title` is the visible label. The server adds `"options": null` per field.

`options` on a form is a **UI gate, not a runtime one**: a form action saved with `"options": []`
runs fine, but the console will not enable **Test Action** until at least one option exists.

Outputs: `interaction_id`, `interaction_type`, `interaction_url`
(`{console}/hyperautomation/interactions/{interaction_id}`, live the moment the action runs).
For a CHOICE interaction the URL is per-option, `{{create-slug.interaction_url.<option>}}`; for a
FORM it is the single `{{create-slug.interaction_url}}`.

### Wait for Interaction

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

**Field name trap**: this action uses `identifier` (not `interaction_id`) and `time_value`
(not `value`). Earlier docs got this wrong; the corpus is unambiguous.
`expected_respondents: N` blocks until N analysts have responded; default to 1.
Timeout maximum is 7 days. The execution shows state `Waiting` while parked.

Form response output:

```json
{
  "response": {
    "response_type": "single",
    "result": { "ticket_number": "CHG 1234", "approve": true },
    "responder": { "id": "<user id>" }
  },
  "timeout": false
}
```

Reference values as `{{wait-slug.response.result.<field_name>}}`, the timeout branch as
`{{wait-slug.timeout}}`, the submitter as `{{wait-slug.response.responder.id}}`.

> **HARD RULE: wrap every OPTIONAL form field in `Function.DEFAULT`.** A blank optional field is
> ABSENT from `response.result`, and a bare reference to an absent attribute errors the whole run.
> `{{Function.DEFAULT(wait-slug.response.result.optional_field, "not provided")}}`. See
> `interaction-forms.md`.

Activation enforces the pairing: a Create Interaction whose `interaction_id` no Wait references
will not activate.

### Wait for Slack

```json
{
  "type": "wait_for_slack",
  "tag": "core_action",
  "data": {
    "name": "Wait for Slack",
    "action_type": "wait_for_slack",
    "message_ts": "{{post-alert.body.ts}}",
    "time_unit": "days",
    "value": 5
  }
}
```

Reference response: `{{wait-for-slack.body}}`, `{{wait-for-slack.timeout}}`,
`{{wait-for-slack.body.actions[0].value}}`

### LLM (native AI action)

A first-class core action, **not** an OpenAI/Anthropic `http_request` and **not**
integration-backed. It sends one prompt through the SentinelOne AI Gateway and returns the
model's response to later steps, so there is no API key or connection to manage:
`integration_id`, `connection_id` and `connection_name` are all `null` and
`use_connection_name` is `false`. Each run is stateless (no memory of earlier runs) and makes
one synchronous request. In the editor it is **Add Action > Core > LLM Actions**. Public
reference: KB article "The LLM action in Singularity Hyperautomation" (000013038).

```json
{
  "type": "llm",
  "tag": "core_action",
  "connection_id": null,
  "connection_name": null,
  "use_connection_name": false,
  "integration_id": null,
  "data": {
    "name": "AI Summary of auth",
    "action_type": "llm",
    "model": "<model id from the target console>",
    "prompt": "Look at the results at {{local_var.auth_details}} and summarise with your verdict at the end.",
    "response_format": "off",
    "json_schema": ""
  }
}
```

| Field | Required | Notes |
|---|---|---|
| `model` | yes | The id of a model tier. Read the ids from the target console (below), never copy one from another console or from memory. |
| `prompt` | yes | Free text with the normal `{{...}}` expressions. Reference workflow data through variables instead of pasting it, so the prompt stays the same across runs. Never put a secret variable in a prompt. |
| `response_format` | yes | One of `"off"`, `"auto"`, `"strict"`; any other value is refused at import with 422 "Input should be 'off', 'auto' or 'strict'" (3 consoles). |
| `json_schema` | yes | A JSON **string**, never an object: build it with `json.dumps(schema, indent=2)`. The console editor stores the schema as text, so an object only opens there after it is re-saved as a string. With `"off"`, use `""` (what the UI saves); `null` also appears in the corpus. |

**Model tiers.** The editor offers tiers rather than named models:

| Tier | Use it for |
|---|---|
| Quick | Classification, extraction and short results. Start here; it fits most triage work. |
| Balanced | Condensing content, enrichment and judgments that weigh several factors. |
| Max | Hard reasoning: conflicting evidence, high-consequence decisions, long documents. |

Move up a tier only when Quick fails your own test cases. A higher tier costs more credits for
the same request.

To find the ids, call
`GET /web/api/v2.1/hyper-automate/api/v1/workflow-actions/{workflow_id}/{version_id}/models/available`
with `siteIds` or `accountIds` for the workflow's scope (any workflow id and version id in that
scope works). Each entry has `id` (the value for `model`), `model_name` (`quick`, `balanced`,
`max`) and `model_display_name`. Use whatever tiers the console returns. An id the console does not
offer still imports and activates, and the step then fails at run time with
`"Provided model is not authorized for this client."` The tier name (`"quick"`) in place of the
id also runs, but the id is the form the editor writes, so emit the id.

**Response format.** The editor labels map to the JSON values:

| Editor label | `response_format` | What `data` holds |
|---|---|---|
| Off | `"off"` | Free text (a string). Best for report text, notes, email bodies. Do not feed it to a branch or a third-party tool. |
| JSON (Auto) | `"auto"` | A parsed JSON object whose shape is not guaranteed. The prompt must contain the word "JSON", or the step returns an error. |
| JSON Schema (Strict) | `"strict"` | An object that conforms to `json_schema`, built in the editor's field schema builder (Basic or Advanced). |

Use **strict** for anything a later step branches on, loops over, or writes to another system.
Give it a real schema: list every field under `required`, set `additionalProperties: false`, and
use `enum` for any value a Condition tests. A strict step returns the enum, integer and array
types its schema declares. Strict with `json_schema: ""` is accepted at import and behaves like
auto (an object of no fixed shape), so it guarantees nothing.

**Output.** The step returns `status` (`success` when the model returned a usable response) and
`data`. When the response is JSON, `data` is the parsed object with keys normalised for dot
access. Read the output at `.data`, not `.body`: `{{ai-summary.data}}`,
`{{ai-summary.data.verdict}}`, `{{ai-summary.status}}`. A step added in the editor without being
renamed is `{{llm-action.data}}`; a second one is `{{llm-action-2.data}}`.

**Branching on a strict output.** A field can be read directly
(`{{ai-triage.data.route}}`). When a missing or unexpected value must fall to a safe route, read
it with JQ and a default, one variable per field, then branch on the variable:
`{{Function.DEFAULT(Function.JQ(ai-triage.data, local_var.jq_triage_route, true), "investigate")}}`.
Make the default the safe route (investigate or escalate), never the destructive one, and test
the value with `equals` against an enum member.

**Testing in the editor.** The step's **Test** section sends a real request and shows the model
output, whether it conformed to the schema, and the credits the run consumed. Test runs are billed
like production runs. Test Downstream, Manual Output and Save As Custom Action work as on other
steps.

**Credits.** Every run draws on the Singularity Credits balance shared with other SentinelOne AI
features: at least 1 credit, in whole credits, priced at run time from the tokens sent and
received and the tier. Short Quick requests usually cost the 1-credit minimum. When the balance
runs out, the step shows **Failed - Insufficient Credits**, the rest of the workflow still runs,
and the workflow stays active; later runs succeed once credits are restored. A failed step has no
usable answer, so check `{{<slug>.status}}` is `success` before any step uses `.data`, and wire an
error branch for the failure so a triggering workflow does not silently produce nothing.

**Limits.** One request per run, no conversation context between runs, a 32 MB maximum response
and a 15-minute request timeout. Responses are not deterministic: confirm critical decisions with
a Condition step or a human approval (`references/interaction-forms.md`).

**If the console does not accept the `llm` action** (the step is missing from the editor, or the
import, activation or run is refused because of it), LLM actions are off for that scope. They are
off by default and an admin turns them on per scope under **Policy & Settings > AI Management**;
enablement does not inherit, so turning them on for an account leaves its sites off. If the option
is not there, tell the user to contact their SentinelOne account team to turn it on, and offer the
same flow without the `llm` step in the meantime.

Use it for: alert triage verdicts, extracting indicators from free text, human-readable incident
summaries, and picking one response action by name from a fixed list (see
`autonomous-soc-template.md`).

**Start from an LLM Cookbook template.** The console's template library (Hyperautomation >
Templates) has ten LLM Cookbook workflows, each a working pattern. Find them by name; template ids
differ between consoles. Cookbooks 1 to 5 set the output contract in the prompt; 6 to 10 use strict
schemas and are the better base for anything that branches.

| Job | Template |
|---|---|
| Route an alert to one of a few outcomes, with a separate human-readable rationale | LLM Cookbook 1 - The Router |
| Extract indicators from pasted text in the Threat Intelligence API's own type names | LLM Cookbook 2 - The Extractor |
| Produce email-ready HTML instead of markdown | LLM Cookbook 3 - The Renderer |
| Rank a PowerQuery result by what needs attention, posted to Slack | LLM Cookbook 4 - The Analyst |
| Propose a remediation, critique it in a second call, then ask for approval | LLM Cookbook 5 - The Advocate |
| Route on an enum plus an integer confidence, with a threshold kept in the workflow | LLM Cookbook 6 - The Gatekeeper |
| Return an array of typed IOCs and loop straight into the Threat Intelligence API | LLM Cookbook 7 - The Harvester |
| Fill one nested analysis object and render it as both an email and an alert note | LLM Cookbook 8 - The Composer |
| Daily digest of open HIGH/CRITICAL alerts that sends nothing on a quiet day | LLM Cookbook 9 - The Dispatcher |
| Two calls in tension (proposal, typed objections) with an approval gate | LLM Cookbook 10 - The Tribunal |

Full descriptions are in `marketplace-templates.md`.

---

## COMMON PATTERNS

### Success/Fail branch pattern (used throughout M365 workflows)

```text
Action → Condition (Is Success, checks status_code) → 
  TRUE: Variable (success note) → HTTP (add note)
  FALSE: Variable (fail note) → HTTP (add note)
```

### Add Note to Unified Alert (GraphQL mutation: most common pattern)

```json
{
  "name": "Add Note to Alert",
  "action_type": "http_request",
  "method": "post",
  "url": "{{Connection.protocol}}{{Connection.url}}/web/api/v2.1/unifiedalerts/graphql",
  "payload": "{\n  \"query\": \"mutation AddNoteToAlert($note:String!, $id:String!) { alertTriggerActions(actions:[{ id:\\\"S1/alert/addNote\\\", payload:{ note:{ value:$note }}}], filter:{ or:[{ and:[{ fieldId:\\\"id\\\", stringEqual:{ value:$id } }]}]}) { ... on ActionsTriggered { actions { actionId } } } }\",\n  \"variables\": {\n    \"id\": \"{{singularity-response-trigger.data.id}}\",\n    \"note\": \"{{local_var.note_markdown}}\"\n  }\n}"
}
```

### Add Note to the alert's Case (Case Management GraphQL)

Two `http_request` actions: find the case, then write to it (skip the second when `caseForAlert` is null).

```json
{
  "name": "Find Alert Case",
  "action_type": "http_request",
  "method": "post",
  "url": "{{Connection.protocol}}{{Connection.url}}/web/api/v2.1/cases/graphql",
  "payload": "{\n  \"query\": \"query q($a: ID!) { caseForAlert(alertId: $a) { id publicId } }\",\n  \"variables\": { \"a\": \"{{singularity-response-trigger.data.id}}\" }\n}"
}
```

```json
{
  "name": "Add Note to Case",
  "action_type": "http_request",
  "method": "post",
  "url": "{{Connection.protocol}}{{Connection.url}}/web/api/v2.1/cases/graphql",
  "payload": "{\n  \"query\": \"mutation n($c: ID!, $t: String!, $h: String!) { createNote(caseId: $c, contentPlainText: $t, contentHtml: $h) }\",\n  \"variables\": {\n    \"c\": \"{{find-alert-case.body.data.caseForAlert.id}}\",\n    \"t\": \"{{local_var.note_text}}\",\n    \"h\": \"<p>{{local_var.note_text}}</p>\"\n  }\n}"
}
```

Variable types: ids are `ID!`, text is `String!`. More case write-backs (message, IOC link, close) are
in `api-integration.md`, "Case write-backs".

### SDL Query (AI SIEM Singularity Data Lake)

```json
{
  "method": "post",
  "url": "{{Connection.protocol}}{{Connection.url}}/sdl/api/query",
  "payload": "{\n  \"filter\": \"dataSource.name = 'indicator' and metadata.uid = '{{singularity-response-trigger.data.indicators[0].id}}'\",\n  \"startTime\": \"{{singularity-response-trigger.data.indicators[0].eventTime}}\",\n  \"endTime\": \"{{Function.DELTA(singularity-response-trigger.data.indicators[0].eventTime,-0.1)}}\"\n}"
}
```

### PowerQuery (SDL Power Query)

```json
{
  "method": "post",
  "url": "{{Connection.protocol}}{{Connection.url}}/sdl/api/powerQuery",
  "payload": "{\n  \"query\": \"endpoint.name = '{{local_var.hostname}}' | group count() by event.type\",\n  \"startTime\": \"24h\"\n}"
}
```

### TI Ingestion (Threat Intelligence IOC)

```json
{
  "method": "post",
  "url": "{{Connection.protocol}}{{Connection.url}}/web/api/v2.1/threat-intelligence/iocs",
  "payload": "{\n  \"filter\": { \"siteIds\": [\"<your-site-id>\"] },\n  \"data\": [{\n    \"type\": \"IPV4\",\n    \"validUntil\": \"{{Function.DELTA_NOW(-72)}}\",\n    \"description\": \"TOR exit node\",\n    \"method\": \"EQUALS\",\n    \"creationTime\": \"{{Function.DATETIME_NOW()}}\",\n    \"externalId\": \"OSINT\",\n    \"value\": \"{{loop.item}}\",\n    \"originalRiskScore\": \"50\",\n    \"severity\": \"5\",\n    \"source\": \"My TI Library\",\n    \"name\": \"TOR Node Indicator\"\n  }]\n}"
}
```
