# Expression rules

Failures that appear only at runtime or activation, and how to avoid each one.

---

## 1. `Function.JQ(..., true)` returns a STRING

The third argument means raw output, so the result is handed on as **text**, not an object. Any
downstream `Function.JQ` that indexes it fails:

```text
Couldn't apply jq filter ... Error: Cannot index string with string "rows"
```

This bites whenever one JQ step feeds another, merge then roll up, parse then filter. Defensive
prelude for any jq program that consumes another jq step's output:

```jq
def asobj: if type == "string" then (fromjson? // {}) else (. // {}) end;
(asobj.rows // []) | ...
```

Accept both shapes rather than assuming; the same program then works whether HA hands over text or
a materialised object.

## 2. `Function.PARSE_JSON` rejects an already-materialised object

A JSON literal built by template interpolation is **already an object**. Passing it to `PARSE_JSON`:

```text
Object of type 'dict' cannot be converted to JSON, only JSON string is allowed
```

The failure also cascades: the *next* action reports
`Object of type UnresolvedLanguageReference is not JSON serializable`, so look one action earlier
for the cause. Pass interpolated JSON straight to `Function.JQ`.

## 3. A `local_var` cannot be read by the action that defines it

```text
Local Variable jq_pick couldn't be found. Please make sure the referenced
variable is defined and executed before this action.
```

Variables in one `variable` action are not visible to later variables **in that same action**. Split
into two actions. (Also stated in `validation-rules.md`; repeated here because it is hit at runtime,
not at validation.)

## 4. Quote-bearing expressions inlined in a payload fail at ACTIVATION

Import succeeds. Activation returns:

```text
400 {"errors":[{"type":"invalid_references","actions_ids":["<id>"]}]}
```

Cause: an expression containing quotes inlined into an `http_request` JSON payload, where the
serialiser escapes them. The same expression evaluates correctly on its own, so the cause is the
inlining, not the expression.

**General rule, not a JQ-specific tip:** hold any quote-bearing expression in a `variable` action
and reference `local_var.*` from the payload.

## 5. Absolute calendar-day windows

`timebucket('1d')` is aligned to absolute UTC midnight, but `DELTA_NOW` is a **rolling** window. A
rolling window only contains a complete day bucket if it reaches back `run_hour + 24h`, so the width
needed tracks the schedule, 26 h at 01:00, 39 h at 14:00. **Moving a flow's schedule
changes how much it scans**, and can leave it scanning no complete bucket at all.

This form is hour-independent and exactly 24 h:

```text
startTime  {{Function.FORMATTED_DATE(Function.DELTA_NOW(24), "%Y-%m-%dT00:00:00Z")}}
endTime    {{Function.FORMATTED_DATE(Function.DATETIME_NOW(), "%Y-%m-%dT00:00:00Z")}}
```

Store these in a `variable` action per section 4, not inline in the payload.

## 6. Test expressions before deploying

`POST /hyper-automate/api/public/workflow-action-expressions/{base_action_id}/evaluate-expression`
evaluates an expression against a real action context. Use it as a test loop for anything
non-trivial rather than deploying and hoping.

Two rules:

- `base_action_id` must be a runtime action **UUID**. The export's `export_id` is a small integer and
  returns `422 uuid_parsing`.
- Evaluating against an action whose upstream has not run returns
  `The following actions need to be tested before: <slug>`. Pick a trigger or a first action instead.

## 7. Validate every `Function.*` against the documented list

It is easy to write a plausible-sounding function that does not exist, such as `Function.OBJECT` or
`Function.EPOCH_NANOS_DAYS_AGO`. There is no `Function.OBJECT`, compose a JSON literal by template interpolation instead, and there is no
epoch-nanos helper, derive the value inside jq.

Cheap guard: fail the build on any `Function.<NAME>` not present in `functions-reference.md`.

## 8. The fake-attribute "throw" idiom

A `variable` action referencing a deliberately non-existent attribute is an intentional way to
**fail a run**, with the attribute name doubling as the error string:

```text
{{poll-action.body.LRQ_TERMINATED_see_lrq_http_status_and_lrq_error_body}}
```

The resulting error is intentional, not a defect in the flow. To make it useful, set the real diagnostics in **preceding** variables in the same action so the execution
record carries the actual status code and message, then throw last:

```text
lrq_http_status  {{poll-action.status_code}}
lrq_error_body   {{Function.JQ(poll-action.body, "(.message // .code // .detail // tostring)", true)}}
abort            {{poll-action.body.LRQ_TERMINATED_see_lrq_http_status_and_lrq_error_body}}
```

The first two resolve and are recorded; only the third throws.

## 9. Retrying a poll cannot revive a dead query

An LRQ killed backend-side surfaces as a poll returning
`500 "timeout prevented savelookup from completing"` or `408`. The query is already gone, so
`retry_on_status_codes` on the poll action burns the whole budget for nothing. **Retry means
relaunch.** Either widen the poll budget for slow-but-alive queries, or restructure so a
termination relaunches the query.

## 10. Export and activation surface details

- Export is `GET .../workflow-import-export/export/{workflow_id}/{version_id}`. Omitting
  `version_id` returns `404`, so a 404 here means the path is missing `version_id`.
- A token without `Hyper Automate.workflowsExport` gets a flat `403 Insufficient permissions` on
  both single and batch export while list and execution reads keep working, so check that
  permission before relying on export.
- The platform **reassigns `export_id`** on export. Diffing two exports by `export_id` compares
  unrelated actions. Normalise to a name-keyed graph first.
- Loop children carry `parent_action` set to the loop's `export_id`, and the loop connects to its
  first child with `custom_handle: "inner"`.

## 11. Build a request body that carries an array in jq

When a request body carries an array, such as a list of rule ids, build the whole body in jq and
send it as the payload. Dropping a jq-built array string into the middle of a JSON payload template
(`"{\"platformRuleIds\": {{local_var.ids}}, ...}"`) produces a body the API does not accept (400),
because the template and the inserted string are not joined into valid JSON the way they look.

The pattern that works:

- a variable holding the filter, e.g. `{platformRuleIds: [.data[].id | tostring], scopeId: "<id>",
  scopeLevel: "account"} | tojson` (filters with quotes go in a variable, see 4);
- `{{Function.JQ(<step>.body, local_var.jq_body, true)}}` into `local_var.body`;
- `"payload": "{{local_var.body}}"`.

Keep 19-digit ids as strings in jq (`tostring`): jq holds numbers as doubles, which cannot carry
19 digits exactly.

## 12. Loop caps: use `fixed` for a hard limit

A `while` loop runs until a `break_loop` fires; its exit is the break, not `number_of_iterations`.
A `fixed` loop runs exactly `number_of_iterations` times, and a `break_loop` inside it ends it early.
For a poll or batch loop that must stop after a set number of rounds, use `loop_type: "fixed"` with
that number as `number_of_iterations` and a `break_loop` for the normal exit.
