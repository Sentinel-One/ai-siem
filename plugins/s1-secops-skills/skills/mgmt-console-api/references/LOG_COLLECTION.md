# Log collection rules: collect host logs with the SentinelOne agent

A log collection rule tells the agents in a scope which log files to read. The agent sends the lines
to the Data Lake, a parser turns them into fields, and no second collector is installed. Use it when
the log sits on a machine that already has the agent.

Every step below works over the API: create, list, update, pause, export and delete. Field lists and
permissions for each endpoint: `references/tags/Log_Collection.md`.

**Every answer about collecting a log covers three parts,** also when the user asks only for the rule:

1. **The rule:** the scope, the agent type and the path.
2. **The parser:** the name of one that exists, or the offer to write one (`sdl-log-parser`). Without a
   parser the lines still arrive, as raw text under `dataSource.name = 'LogCollection'`.
3. **The check:** a line written to the file, and the query in [Check that it works](#check-that-it-works).

## Before you start

| Need | Detail |
|---|---|
| Agent version | Windows 26.2, macOS 25.1, Linux 25.1.2, Kubernetes 25.3, OpenShift and Docker 26.2, or later |
| Licence | Data Ingest with Retention on the scope |
| Permissions | `Log Collection Rules.view`, `.create`, `.edit`, `.activate`, `.delete` |
| Parser | Optional, one per rule. Deploy it first (`sdl-log-parser`) at a scope that covers the agents |

Confirm the scope, the path, and that the user wants the rule on every agent of that type in the
scope. To start with a few machines, put them in a group and use `scopeLevel: "group"`.

## Create a rule

`POST /web/api/v2.1/log-collection/rules`. The fields go at the top level of the body, with no `data`
wrapper (a wrapped body returns 400 `scopeLevel: Missing data for required field`). The rule is active
as soon as it is created.

Windows, flat files:

```json
{
  "scopeId": "<siteId>",
  "scopeLevel": "site",
  "name": "App logs",
  "agentType": "windows",
  "windowsParams": {
    "collectionType": "flatFileLog",
    "collectionPathOrChannel": "C:\\App\\logs\\*.log",
    "parser": "my-app-parser",
    "excludedLogs": [".*debug.*"],
    "logPrefix": "\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}"
  }
}
```

Linux:

```json
{
  "scopeId": "<siteId>",
  "scopeLevel": "site",
  "name": "App logs",
  "agentType": "linux",
  "linuxParams": {
    "collectionPath": "/var/log/app/*.log",
    "parser": "my-app-parser",
    "excludedLogs": [".*debug.*"]
  }
}
```

macOS takes `macosParams`. For a file: `collectionPath`, `configurationType: "collectionPath"`,
`collectionType: "flatFileLog"`. For the unified log, put the predicate in `collectionPath` and use
`configurationType: "predicate"`, `collectionType: "unifiedLogging"`, with `infoLogs` and `debugLogs`
as needed.

Containers use `agentType: "k8s"` and `k8sParams`. They select by tag, not path:
`collectionTags: ["namespace:payments"]`, `excludedTags: ["name:sidecar"]`. A tag must start with
`name:`, `image:` or `namespace:`.

Windows event logs use the same endpoint with `collectionType: "windowsEventLog"` and the channel name
in `collectionPathOrChannel`.

## Field behaviour

| Field | What to know |
|---|---|
| Path | End it with a file pattern. `C:\App\logs\*.log` works; `C:\App\logs` or `/var/log/app` with no pattern collects nothing and gives no error. Subfolders are not included: add a rule for each |
| `excludedLogs` | A list of regular expressions matched against the file path, not wildcards. `.*debug.*` is right. An invalid expression returns 400 |
| `logPrefix` | The regular expression that starts a new event, for multi-line logs such as stack traces. Leave it out for one-line logs: each line is then its own event. Do not start it with `^`: lines written together are then joined into one event |
| `parser` | The name only, without `/logParsers/`. The name is not checked. If it is misspelled, the events still arrive, unparsed, with `dataSource.name = 'LogCollection'` |
| `name` | Unique in the scope. A second rule with the same name, or the same path and settings, returns 409 |
| `scopeId` | Required unless `scopeLevel` is `global` |

Collection starts when the agent receives the rule. Plan for new lines only: lines already in a file at
that point are normally not sent, and a file created later is read from its first line. To load
history, send it with `hec_ingest` and the same parser.

Each file in the path needs its own first line. A new file that begins with exactly the same line as a
file already being collected is treated as that file, and its lines are not sent (measured on Linux).
This matters for daily logs that open with a fixed header. Before you rely on such a rule, confirm that
lines from a second file arrive.

A line that the parser discards, such as a `#` comment, can still appear as an event with no message
and `dataSource.name = 'LogCollection'`. Filter on your own `dataSource.name` to leave it out.

UTF-8 and UTF-16 files both work. Renaming a file to rotate it does not send its lines twice. Lines
written in the last moments before a rename out of the pattern can be missed, so leave a short gap, or
keep the rotated name inside the pattern.

## Check that it works

First events normally arrive within 1 to 5 minutes. Then:

```text
dataSource.collector = 'S1:LogCollection'
| group events = count(), last = max(timestamp) by rule = s1\:ruleId, endpoint.name, logfile, parser, dataSource.name
| sort -events | limit 100
```

| Field | Meaning |
|---|---|
| `dataSource.collector` | `S1:LogCollection` on every event from these rules |
| `s1:ruleId` | The `uuid` of the rule, not its `id`. Write it as `s1\:ruleId` in PowerQuery |
| `logfile` | Full path of the source file |
| `parser` | The parser name on the rule |
| `endpoint.name`, `agent.uuid`, `site.id` | The machine, added for you. No enrichment step is needed to know the host |
| `dataSource.name` | Set by your parser. `LogCollection` means the line was not parsed |

Map the log's own time to `timestamp` in the parser. Without it, the event time is the time of
collection. A parser edit takes up to 5 minutes to apply.

## List, update, pause, export, delete

Paths are under `/web/api/v2.1/log-collection`.

| Action | Call |
|---|---|
| List | `GET /rules?siteIds=<id>&name__contains=<text>`. Name a scope: a filter by `ids` alone returns nothing. `accountIds` returns the account's own rules; add `includeChildren=true` to include its site and group rules. Filters include `agentType`, `collectionType`, `enabled` and `parser__contains` |
| Read one | The list with `ids` and the scope. `GET /rules/<id>` is not a read: that path takes an agent type such as `windows` |
| Update | `PUT /rules/<id>` with the full body, as for create. A partial body returns 400 |
| Pause or resume | `POST /rules/activation` with `{"data": {"activate": false}, "filter": {"ids": ["<id>"]}}`. Lines written during the pause are not collected later |
| Export | `GET /rules/export?siteIds=<id>` (CSV), or `/rules/export/<agentType>` |
| Count by type | `GET /agent-type-count?siteIds=<id>` |
| Delete | `DELETE /rules` with `{"filter": {"ids": ["<id>"]}}`. Always filter by `ids` |

Changes reach an online agent within a few minutes, with no restart.

## Nothing arrives

1. Is the agent online and at the version above? `GET /web/api/v2.1/agents?ids=<id>` (`isActive`,
   `agentVersion`).
2. Is the rule enabled, at a scope that contains the agent, and for the right `agentType`?
3. Does the path end in a file pattern, and does a matching file exist on that machine? A path that
   matches no file shows no error. List the folder with a RemoteOps script.
4. Has anything been written since the rule arrived? Old lines are normally not sent.
5. Does `excludedLogs` match the file?
6. Does the file start with the same line as another file in the path? See above.
7. Search by `dataSource.collector`, not by your `dataSource.name`: an unparsed line has the name
   `LogCollection`.

To catch a rule or machine that stops later, see "Logs collected by the agent" in
`sdl-solutions/references/ingest-health-monitoring.md`.
