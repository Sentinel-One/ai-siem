# Choosing the rule type

`scripts/dl_classify.py` applies the order below and prints the rule number and
a reason. Confirm or override it; an override needs a written analyst reason in
the review packet. The output keeps the two apart: `classified` holds the
classifier's own type, rule and reason; when the spec sets `type`, `type` is the
spec's and `override` carries `requested`, `classifier` and the reason
(`spec.typeReason` or `spec.overrideReason`). The classifier reads the query
structure and the spec's own type signals (the query, correlation sub-queries,
`firstSeen.query` and tracked fields), not narrative prose: a "then" in the
behaviour text does not make a single-event rule a sequence. A join that orders
two steps on one entity across two sources is a correlation (row 4). A
`firstSeen` block counts only with `entitiesAndFields`, and a tracked field on
the First Seen denylist sends the rule to the scheduled fallback. Payload shapes and limits are in `platform-facts.md`;
`scripts/dl_payload.py` builds and validates them.

| Order | Signal in the use case | Type | Why this and not a cheaper type |
|---|---|---|---|
| 0 | A platform library rule already covers it | Enable or duplicate that rule | Platform rules carry MITRE, entities and investigation support that custom rules do not. Always check first (L1). |
| 1 | Absence ("source stopped sending"), match against an external list, self-join, impossible travel | HA watchdog | No rule type holds this state. A Hyperautomation workflow runs the query on a schedule and posts the alert itself. For a source or device going silent, deploy sdl-solutions ingest health instead of a new watchdog. |
| 2 | First time, never seen, rare, new parent-child, new destination | First Seen (`uebafirstseen`) | The platform keeps the per-entity baseline. Fallback when it is off, capped (10 per scope) or a tracked field is denylisted: a `savelookup` baseline plus a scheduled rule that alerts on values missing from it. |
| 3 | The scheduled evaluator refuses the body (leading `dataset` or `datasource`, `savelookup`, `now()` before the group) | HA watchdog | Same as row 1. |
| 4 | Two or more distinct signals on the same entity inside a window, optionally in order | Correlation | Matches the sequence natively. A join in a scheduled rule does the same work more expensively and with a lookback gap. |
| 5 | Counting, distinct, threshold, join, union, multi-source, or anything unresolved | Scheduled PowerQuery | The only type that aggregates. A body with pipes must contain `\| group`; a bare filter is valid and its threshold counts events. |
| 6 | One event is sufficient evidence | Single event (`events`) | Real time and cheapest. Supports mitigation, as correlation does. Use it only when one event alone justifies waking an analyst. |

## Design rules per type

**Single event**

- One filter expression; no pipes, no functions.
- `queryLang: "2.0"` always (omitted is stored as 1.0).
- Exclude the benign twin in the logic, not by host (the golden DL-G1 excludes `$false`).

**Scheduled**

- Group by an entity, never by `dataSource.name` alone.
- Add `tag != 'logVolume'` to the initial filter.
- Interval must divide 1440, and the lookback must fit the cap for that interval.
- Nothing time-relative (`now()`, `querystart()`, `queryspan()`) and no `cidr` or `wildcard` lookup before the first group.
- Dedup is on by default: a persisting row alerts once. Use `coolOffMinutes` to re-notify, not `disableStreaksLogic`.
- Cast numeric fields with `number()` before `sum`, `avg`, `max` or `min`.
- The lookback must cover the behaviour: a two-hour lookback missed a sequence that unfolded over a day.
- Do not map a column that every row shares as an entity, because cool-off then mutes real positives.

**Correlation**

- Use a window of 60 minutes or more so ingest lag does not split a sequence.
- With `custom`, `entitiesAndFields` is OR within a group and AND across groups. One group, `[["endpoint.name"]]`, means "same endpoint". Put the aliases for one entity in one group: a group per sub-query never fires.
- No pipes in a sub-query, and open it with a positive predicate.
- Mitigation is allowed, as on single event rules.
- `matchInOrder: true` when order is the evidence (disable, then clear).

**First Seen**

- Track low-cardinality fields: host, process name, country, parent-child pair.
- One field per group. Two fields in one group are fallback names for one value, and values seen only under the second name alert once after the rule goes Active (`platform-facts.md`).
- A command line can narrow the filter but cannot be tracked. When the newness key exists only in a command line (a relay host, an account name in arguments), take it from another event that carries it as its own field (for example the process's own DNS or network event), or use the scheduled fallback in row 2. That fallback has no proof steps in this skill yet: `savelookup` is refused in a scheduled body, so the baseline table is built and refreshed outside the rule, and the proof covers only the scheduled rule against a table you seeded.
- First Seen judges one event. A library rule that joins two events and then checks newness must be folded into one event condition (the filter keeps the second event's own fields and drops the join: what the first event contributed, such as the parent's command line or a prior logon, is lost, and the rule says so in `limitations`), or become a scheduled rule.
- Allowlist placeholders in a library rule (approved relays, admin accounts, jump hosts) are not literals in the body: move them to tuning or a detection exclusion, which a First Seen rule accepts (sdl-solutions "detection exclusions"). In seeds, use reserved example domains (`example.com`, `example.net`) for them.
- Changing the query, or an attached exclusion, resets the baseline.
- A new host makes everything new for a day: suppress or accept that.

**HA watchdog**

- Build it with the hyperautomation skill. sdl-solutions "custom detections with MITRE mapping" is the reference shape.
- Action names are load-bearing: renaming an action breaks every reference to it.
- One alert per run, so group upstream.

## Lint checks on the body

`dl_lint.py` checks the traps below as well as the design gaps. PowerQuery
grammar checks come from `pq_lint.py`, kept identical to the powerquery skill's
copy, and its catalogue is the reference for them. Backslash counts are as
written in the rule text (see `platform-facts.md`):

- `E_CONTRADICTION` (error): an initial filter with no OR pins one field with
  `=` or `==` to two different values (`winEventLog.id = 4625 AND
  winEventLog.id = 4624`). It never matches one event; a sequence is a
  correlation.
- `E_BACKSLASH_QUOTE` (error): a single backslash before a closing quote, which
  escapes the quote (`'\appdata\'`).
- `W_LITERAL_BACKSLASH` (warning, every type): a single backslash in a string
  literal. Double it: a real-time create and PowerQuery both read `\\` as `\`.
- `E_REGEX_BACKSLASH` (error, every type): a single backslash in a `matches`
  or regex literal before a letter, a digit, a regex operator
  (`+*?()[]{}|^$`) or `-` inside `[...]`, or a trailing one (`\d`, `\s`,
  `\W`, `\+`). The real-time engine and PowerQuery both drop it, so `\s`
  matches the letter s (measured 2026-12-09) and `\+` becomes a quantifier.
  Double it (`\\s`) or use a backslash-free class (`[ ]`, `[0-9]`,
  `[[:space:]]`); both work in both engines.
- `W_REGEX_BACKSLASH` (warning, every type): a single backslash before a dot
  or other punctuation (`\.`). It reaches the regex as `.`, any character, so
  the pattern can over-match, though the rows are often the same. Double it
  (`\\.`) or use a class (`[.]`). `\/`, `\:` and `-` outside `[...]` are not
  flagged: the regex is the same as the doubled form.

## MITRE on the alert

1. When the scope has native MITRE mapping, send `mitre: [{"id": "T####"}]` (at most 5). Probe with a draft first; it is a per-scope capability.
2. Otherwise put `ATT&CK: T#### (TA####)` in the description (`dl_payload.py` always does this). When analysts need ATT&CK on the alert itself, add the MITRE watchdog from sdl-solutions, which re-posts the alert with `attacks[]` on `finding_info.related_events[]`.

## Entities

- Emit the entity columns the alert must carry: user, host, source IP, destination IP, hash, process, cloud resource.
- Name each one's role (actor, target, related).
- Use an identifier that binds to an asset: `agent.uuid` with `identifierType: agent.uuid`, the console agent id, the unified asset id, or `serial_number`. Hostname, MAC and IP mappings bound placeholder assets on the test account; see `entity-context.md`.
- See `entity-context.md`.
