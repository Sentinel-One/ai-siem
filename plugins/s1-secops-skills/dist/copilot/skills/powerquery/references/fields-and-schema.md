# Fields and schema

Common field paths in SentinelOne EDR / XDR data. When in doubt about a field name, the fastest way to confirm it is to run a small exploratory query:

```text
event.type = 'Process Creation'
| limit 3
| columns timestamp, endpoint.name, src.process.name, src.process.cmdline
```

and look at what comes back. Typos in field names don't raise errors, missing fields become `null`, so the query "works" but returns nulls.

---

## Core event fields

| Field | Meaning |
|---|---|
| `event.type` | Event type, matched exactly and case-sensitively (`'Process Creation'`, not `'process creation'`). Process: `Process Creation`, `Process Termination`, `Open Remote Process Handle`, `Duplicate Process Handle`. File: `File Creation`, `File Modification`, `File Rename`, `File Deletion`. Registry: `Registry Value Create`, `Registry Value Modified`, `Registry Value Delete`, `Registry Key Create`, `Registry Key Delete`. Network: `IP Connect`, `IP Listen`, `DNS Resolved`, `DNS Unresolved`, and the HTTP method (`GET`, `POST`, ...) for `url` events. Also `Module Load`, `Named Pipe Creation`, `Named Pipe Connection`, `Task Register`, `Task Update`, `Task Start`, `Task Delete`, `Task Trigger`, `Driver Load`, `Command Script`, `Behavioral Indicators`, `Threat Intelligence Indicators`, `Windows Event Log Creation`, `Login`. |
| `event.category` | Event category: `process`, `file`, `registry`, `ip`, `dns`, `url`, `module`, `named_pipe`, `scheduled_task`, `cross_process`, `indicators`, `logins`, `driver`, `command_script`, `threat_intelligence_indicators`. There is no `network` category on EDR telemetry: use `ip`, `dns` or `url`. |
| `event.id` | Unique event ID |
| `event.time` | Human-readable event time |
| `timestamp` | Nanoseconds since epoch; renders as datetime in results |
| `agent.uuid` | SentinelOne Agent UUID: the stable per-endpoint identifier |
| `agent.version` | Agent version string |
| `endpoint.name` | Endpoint hostname |
| `endpoint.os.name` | OS name |
| `endpoint.ip.address` / `src.endpoint.ip.address` | Endpoint IP |
| `site.name` | Site / team the endpoint belongs to |

---

## Process fields

Processes have a source (`src.process.*`), target (`tgt.process.*`), and parent (`src.process.parent.*`) side.

| Field | Meaning |
|---|---|
| `src.process.name` | Executable name (e.g., `powershell.exe`) |
| `src.process.cmdline` | Full command line |
| `src.process.image.path` / `tgt.process.image.path` | Full file path of the process image |
| `src.process.pid` / `tgt.process.pid` | PID |
| `src.process.uid` / `tgt.process.uid` | Process UID (SentinelOne's stable process identity) |
| `src.process.signedStatus` | `signed` / `unsigned` / `unknown` |
| `src.process.signatureStatus` / `src.process.signatureValidation` | Signature validation |
| `src.process.publisher` | Signer publisher |
| `src.process.user` | Process user (username) |
| `src.process.sessionId` | Session ID |
| `src.process.childProcCount` | Child process count (counters on the source process) |
| `src.process.crossProcessCount` | Cross-process access count |
| `src.process.netConnInCount` / `src.process.netConnOutCount` | Inbound / outbound connection count |
| `src.process.tgtFileCreationCount` / `src.process.tgtFileModificationCount` | File activity counters |
| `src.process.storyline.id` | The SentinelOne storyline that groups related events. `tgt.process.storyline.id`, `src.process.parent.storyline.id`, etc. also exist. Use `#storylineid` to search them all. |
| `src.process.parent.name` / `src.process.parent.cmdline` | Parent process |

For identifying a unique process for pivoting/joining: `src.process.uid` is stable; combining with `agent.uuid` and `src.process.pid` is strongest.

---

## File fields

`event.category = 'file'` events populate target-file fields.

| Field | Meaning |
|---|---|
| `tgt.file.path` | Full file path |
| `tgt.file.oldPath` | Previous path (on rename / move) |
| `tgt.file.size` | Size in bytes |
| `tgt.file.type` | File type |
| `tgt.file.sha1`, `tgt.file.sha256`, `tgt.file.md5` | Hashes |
| `tgt.file.modification.date` | Last modified |
| `tgt.file.creation.date` | Created |

Use `#hash = '…'` to find a hash anywhere (MD5, SHA1, or SHA256).

---

## Network fields

Third-party sources place fields differently by parser and connector version: check coverage on the tenant first (`sdl-solutions/references/data-source-onboarding.md`, "Prove a field mapping").

`event.category = 'ip'` (`IP Connect`, `IP Listen`), `event.category = 'dns'` (`DNS Resolved`, `DNS Unresolved`), `event.category = 'url'` (`event.type` is the HTTP method).

| Field | Meaning |
|---|---|
| `src.ip.address` | Source IP (process side) |
| `dst.ip.address` | Destination IP |
| `dst.port.number` | Destination port |
| `event.network.direction` | `INCOMING` / `OUTGOING` |
| `event.network.protocolName` | `tcp`, `udp`, `http`, `tls`, etc. |
| `url.address` | URL (HTTP / TLS / similar) |
| `event.dns.request` / `event.dns.response` | DNS query / answer. `event.dns.response` is empty on `DNS Unresolved`. Names can end in a trailing dot: anchor suffix matches with `\\.?$`. |

Detect internal vs external: `net_rfc1918(dst.ip.address)` (IPv4 private), `net_private(dst.ip.address)` (IPv4 or IPv6 private), or explicit `net_ipsubnet(dst.ip.address, '10.0.0.0/8')`.

---

## Login and identity

`event.category = 'logins'`.

| Field | Meaning |
|---|---|
| `event.login.userName` | Username |
| `event.login.type` | `NETWORK`, `NETWORK_CLEAR_TEXT`, `NETWORK_CREDENTIALS`, `CACHED_REMOTE_INTERACTIVE`, `INTERACTIVE`, `REMOTE_INTERACTIVE`, `UNLOCK`, `SERVICE`, `BATCH`, … |
| `event.login.loginIsSuccessful` | Boolean |
| `event.login.sessionId` | Session ID |
| `src.endpoint.ip.address` | Source endpoint IP on network logins |

---

## Windows Event Logs (`winEventLog.*`) and SIDs

Two distinct Windows sources can be present. They are NOT interchangeable:

- **`dataSource.name='Windows Event Logs'`** (plural, vendor `SentinelOne`): carries the raw Windows SID (`S-1-5-...`) and rich `winEventLog.*` fields. Use this for any SID work.
- **`dataSource.name='Windows Event Log'`** (singular, OCSF-mapped, vendor `Microsoft`): its `account.id` is a numeric value, NOT the `S-...` SID. Do not expect raw SIDs here.

Confirmed fields on the plural `Windows Event Logs` source:

| Field | Example | Meaning |
|---|---|---|
| `winEventLog.data.event.eventData.subjectUserSid` | `S-1-5-18` | Structured subject SID. Authoritative; present where the event schema carries it. |
| `winEventLog.data.event.eventData.subjectUserName` | `CORP-DC01$` | Structured subject account name. |
| `winEventLog.data.event.eventData.subjectDomainName` | `CORP` | Structured subject domain. |
| `winEventLog.description.securityId` | `S-1-5-18` | Parsed from the description text. Broader coverage but only the first ("Subject") Security ID. |
| `winEventLog.description.userid` | `CORP-DC01$` | Parsed account name. |
| `winEventLog.description.accountDomain` | `CORP` | Parsed domain. |
| `winEventLog.id` / `winEventLog.data.event.system.eventID` | `4624`, `4625`, `4985` | Windows Event ID. |
| `winEventLog.channel` | `Security` | Event channel. |
| `endpoint.name`, `agent.uuid`, `site.name` | | Standard host/agent context. |

Well-known SIDs (`S-1-5-18` SYSTEM, `S-1-5-19` LOCAL SERVICE, `S-1-5-20` NETWORK SERVICE, `S-1-0-0` NULL SID, `S-1-5-7` ANONYMOUS LOGON) are reused on every host and present as the local machine account, so they are not 1:1 with a username. Domain SIDs (`S-1-5-21-<domain>-<RID>`) map uniquely to one account. For a SID-to-username lookup, resolve well-known SIDs to canonical names and map domain SIDs to the observed user. A full enrichment build is in `references/automatic-lookups.md`.

---

## Indicator (behavioural detection) fields

SentinelOne's built-in behavioural indicators.

| Field | Meaning |
|---|---|
| `indicator.category` | `InfoStealer`, `Evasion`, `Exploitation`, `General`, `Injection`, `Malware`, `Persistence`, `Privilege Escalation`, `RansomwareProcess`, `Ransomware` … |
| `indicator.name` | Specific indicator (`EventViewerTampering`, `PreloadInjection`, `RawVolumeAccess`, …) |
| `indicator.description` | Longer description: use `contains` on this to find MITRE technique references, e.g., `indicator.description contains 'T1082'` |
| `indicator.metadata` | Additional context |

## Threat Intelligence Indicator fields (`tiIndicator.*`)

A Threat Intelligence Indicator (TII) event is written when an EDR event matches an IOC, whether
from your own IOC store (IOC Management), a Marketplace feed or the Mandiant repository. Matches
found later by a retrospective (retro hunt) pass arrive as the same event type. Filter on
`event.type = 'Threat Intelligence Indicators'` (`event.category = 'threat_intelligence_indicators'`,
`dataSource.name = 'SentinelOne'`). The event also carries the matching process's `src.process.*`
fields, storyline and endpoint fields.

| Field | Meaning |
|---|---|
| `tiIndicator.value` | The IOC value that matched (domain, IP, URL or hash) |
| `tiIndicator.type` | IOC type, for example `DNS`, `IPv4`, `URL`, `SHA1`, `SHA256`, `MD5` |
| `tiIndicator.source` | IOC source, for example `Mandiant`. Values are case-sensitive with `=`: use `in:anycase (...)` |
| `tiIndicator.comparisonMethod` | How it matched, for example `EQUALS` |
| `tiIndicator.name`, `tiIndicator.uid` | IOC name and id, when the source provides them |
| `tiIndicator.malwareNames`, `tiIndicator.threatActors` | Attribution from the source, often empty. Values are delimited by control characters, so match with `contains:anycase`, never `=` |
| `tiIndicator.addedBy`, `tiIndicator.uploadTime`, `tiIndicator.modificationTime`, `tiIndicator.validUntil` | IOC lifecycle metadata |
| `tiindicator.originalEvent.id` | `event.id` of the EDR event that matched. Note the lowercase `tiindicator` prefix: the camel-case `tiIndicator.originalEvent.*` form is not a field |
| `tiindicator.originalEvent.traceId`, `.time`, `.index` | Batch trace id, time and index of the original event (`event.id` is `<traceId>_<index>`) |

Matches per endpoint and source:

```text
event.type = 'Threat Intelligence Indicators'
| group matches = count(), iocs = estimate_distinct(tiIndicator.value),
        first_seen = min(event.time), last_seen = max(event.time)
  by endpoint.name, tiIndicator.source, tiIndicator.type
| sort -matches
| limit 50
```

Each match with the event that triggered it (one-to-one on `event.id`):

```text
| join
  ti = (event.type = 'Threat Intelligence Indicators'
        | columns oid = tiindicator.originalEvent.id, ioc = tiIndicator.value),
  orig = (event.type != 'Threat Intelligence Indicators' event.id = *
          | columns oid = event.id, orig_type = event.type, dns = event.dns.request)
  on oid
| columns oid, ioc, orig_type, dns
```

Alerting on matches is a single-event STAR rule (`queryType: "events"`, `queryLang: "2.0"`), for
example `event.type = 'Threat Intelligence Indicators' AND tiIndicator.source in:anycase ('Mandiant')`.
Add conditions on `tiIndicator.type`, `tiIndicator.value` or the endpoint to scope it. See
`detection-rules.md`.

---

## Registry, DNS, and module load

Registry: `event.category = 'registry'`. Value events are `Registry Value Create`, `Registry Value Modified` and `Registry Value Delete`; key events are `Registry Key Create` and `Registry Key Delete`. A new value (for example a new Run entry) is `Registry Value Create`, so persistence detections read Create and Modified: `event.type in ('Registry Value Create', 'Registry Value Modified')`. `registry.keyPath` holds the key and the value name, with a `MACHINE\` or `USER\<SID>\` root (not `HKLM\` or `HKU\`): match the key segment unanchored, or the full key and value name with `ends_with`. Read the value data from `registry.value`; the value name is the last segment of `registry.keyPath`.

DNS: `event.category = 'dns'`, with `event.dns.request = 'example.com'`.

Process names: `tgt.process.name` is the image file name (a renamed binary matches by its new name) and `tgt.process.displayName` is the file description. Match on those rather than `tgt.process.image.originalFileName`.

Module load: `event.type = 'Module Load'`, with `module.path`, `module.sha256`, `module.signedStatus`.

---

## RemoteOps script results

A RemoteOps Data Collection script whose output destination is the Data Lake writes a results file
that the Data Lake ingests with no parser: one event per record, the script's own fields at the top
level, queryable in the XDR view. Every event from the run carries this context:

| Field | Meaning |
|---|---|
| `dataSource.name`, `event.type` | `SentinelOne`, `RemoteOps Scripts` |
| `task.parentId` | the run (the `parentTaskId` returned by execute) |
| `task.id`, `task.runScript.name` | the task on one endpoint, and the script file name |
| `agent.uuid`, `endpoint.name`, `endpoint.ip.address`, `endpoint.os`, `site.id` | the endpoint |
| `artifact.type` | `stdout` or `stderr` on console output events, with the line in `task.runScript.stdData` |

Find a run by its parent task, and filter on a field only the script writes so console output from
the same task is never counted as records:

```text
event.type = 'RemoteOps Scripts' task.parentId = '<parentTaskId>' <marker_field> = *
| group records = count() by agent.uuid, endpoint.name
| sort -records
| limit 100
```

Check the landed field layout on the first run before writing panels. Running scripts into the Data
Lake: sdl-solutions `references/remoteops-to-sdl.md`.

---

## Shortcut fields (one more time)

Repeated from the syntax reference because they save real time:

| Shortcut | Expands to |
|---|---|
| `#cmdline` | All process command-line fields |
| `#filepath` | All file path fields |
| `#hash` | All MD5/SHA1/SHA256 fields |
| `#ip` | All IP address fields |
| `#name` | All process name fields |
| `#storylineid` | All storyline ID fields |
| `#username` | All process user fields |
| `#dns` | All DNS request/response fields |

---

## OCSF alignment

SentinelOne fields are increasingly OCSF-aligned. Many queries also work with OCSF categories (`event.category`). When exploring a new data source in **All Data** view, read a couple of raw events first to see which fields are populated, log sources outside EDR/XDR (e.g., SentinelOne Collector logs) don't follow the EDR schema and often put the unparsed text in `message`.

For those `message`-style sources, use:

- `$"regex"` shorthand for `message matches "regex"` (single-escape)
- Explicit `message contains 'text'` for non-regex
- `| parse "…$field$…"` to extract fields on the fly

---

## SDL billing and metering fields

Singularity Data Lake stamps every ingested event with a small set of `sca:`-prefixed metering fields. These are not OCSF or EDR fields; they are added by the ingest pipeline and exist on **every** data source, so they are the reliable way to measure ingest volume, build a chargeback view, and detect ingest lag without depending on a source's own schema. The `sca:` prefix is a colon-namespaced identifier (colons are legal in field names, see `syntax-and-operators.md` §4), so reference the field verbatim including the colon.

| Field | Unit | Meaning |
|---|---|---|
| `sca:bytesToCharge` | bytes | Billable size of the event. Sum it to get ingest volume per source, device, or account, and to drive chargeback. |
| `sca:ingestTime` | epoch **seconds** | When SDL ingested the event. Note the unit mismatch with `timestamp`, which is nanoseconds. Subtract the two to measure ingest lag. |

**Always cast with `number()` before arithmetic.** These columns are string-prone (type-locked at first ingest), so `sum()` / `avg()` / comparisons can return NaN on the raw field without an error. Wrap every metering field in `number()` first.

**Open the query with a presence check, never a bare `*`.** Lead with `sca:bytesToCharge=*` (or `sca:ingestTime=*`) plus `dataSource.name=*` so the initial filter is valid.

### Ingest volume (the common case)

```text
dataSource.name='Windows Event Logs' endpoint.name='<endpoint>'
| group gb = sum(number(sca:bytesToCharge)) / 1024 / 1024 / 1024
```

Works for any source / endpoint combination. Divide by `1024 / 1024 / 1024` for GiB (binary) or by `1_000_000_000` for GB (decimal), depending on preference. The `number()` cast keeps the sum safe against string-typed columns, per the warning above.

Per-source volume leaderboard. `tag != 'logVolume'` drops SDL ingest-metering rows, which also carry `sca:bytesToCharge` and `sca:ingestTime` and would otherwise inflate `events` (on one tenant, 7,390 of 383,044 rows in 12h; their bytes were 0.06% of the total):

```text
sca:bytesToCharge=* dataSource.name=* tag != 'logVolume'
| group bytes = sum(number(sca:bytesToCharge)), events = count() by source = dataSource.name
| let GiB = bytes / 1073741824
| sort -GiB
| limit 25
```

### Ingest lag (event time vs ingest time)

`sca:ingestTime` is in seconds; `timestamp` is in nanoseconds. Convert before subtracting:

```text
sca:ingestTime=* dataSource.name=* tag != 'logVolume'
| let ingest_ts = number(sca:ingestTime)
| let evt_ts = number(timestamp) / 1000000000
| let lag_min = (ingest_ts - evt_ts) / 60
| filter lag_min > 0
| group p95_lag_min = p95(lag_min) by source = dataSource.name
| sort -p95_lag_min
```

Source: used throughout the `sdl-solutions` ingest-health-monitoring templates (volume, chargeback, lag, and per-device baseline panels and detections).

---

## HEC-ingested (`isParsed`) timestamp behaviour

- `event.time` is NOT populated on HEC `isParsed` events; the real event timestamp is `timestamp` (epoch **nanoseconds**). `newest(event.time)` returns null, while `newest(timestamp)` works. `strftime(event.time, '%H')` returns `"00"` for every row without an error (causing off-hours filters such as `hod < '05'` to match every row), whereas `strftime(timestamp, '%H')` returns the real hour.
- `timebucket()` reads the implicit event time and is unaffected. When comparing a table-stored nanosecond `timestamp` with an HA-injected epoch-millisecond timestamp, convert units explicitly (`number(last_ms) / 1000000` or multiply ms by `1_000_000`).

---

## Finding fields you don't know

If you don't know the field name, either:

1. **Use Purple AI first.** `purple_ai_query(question="show me processes that accessed lsass.exe")`; it knows the schema and returns a draft PQ in `powerQuery.query`. Purple does not run it: review it, then run it with `powerquery_run`.
2. **Explore a single event.** `event.type = 'Registry Value Create' | limit 1`, the Event Search UI will show every parsed field; in the MCP call, follow up with `| columns registry.keyPath, registry.value, timestamp` to confirm your guesses.
3. **Use `* contains 'value'` as an initial filter** to find which fields mention a known value, then pivot.
