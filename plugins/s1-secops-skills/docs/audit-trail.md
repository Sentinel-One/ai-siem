# MCP audit trail

The remote (HTTP) edition of s1-secops-mcp keeps an audit trail of what callers ask it to do. Every MCP message, every refused request on the MCP path and every start and stop of the server becomes one audit record. The records are built to be useful to an auditor and safe to keep:

- **No names, e-mail addresses or IP addresses by default.** Callers appear as pseudonymous ids (`MCP_AUDIT_CALLER=hash` replaces them with keyed hashes), tool arguments as names, sizes and a keyed fingerprint. User names, e-mail addresses, request bodies and tool output are not recorded, and IP addresses only when you turn that on. See [What identifies a caller](#what-identifies-a-caller) for the details and the few values kept as the caller sent them.
- **Tamper-evident.** Each record carries a sequence number and the SHA-256 hash of the record before it, so a changed, missing or reordered record shows up when the chain is checked with [`mcp/s1-secops-mcp/http/tools/audit-verify.mjs`](../../../mcp/s1-secops-mcp/http/tools/audit-verify.mjs).
- **Kept in more than one place.** Records always go to the container's standard output, which the platform's log service collects. By default they also go to SentinelOne AI SIEM (the Singularity Data Lake) over the HTTP Event Collector (HEC). The [cloud kits](self-hosting-cloud.md) can add a write-once copy in the cloud's own storage.

The settings are in [remote-configuration.md](remote-configuration.md#audit-trail).

## What is recorded

### Events

| `metadata.event_code` | When | Severity (`severity_id`) |
|---|---|---|
| `start` | The server has started listening. Always sequence 0. It also holds a summary of the audit and access settings (see `unmapped.mcp.config` below) | 1 |
| `rpc` | Each JSON-RPC message on the MCP path, after it was handled: every method, notifications and each message of a batch included. A message that is not valid JSON-RPC is recorded with the outcome `invalid_request` | 1 for any other message that succeeded; 2 for any other message that failed (a read tool error, an unknown tool or method, an invalid message); 3 for every write call, whether it succeeded or failed, a call refused because the server is read-only or because the caller may only read, and a refused file argument; 4 for a call refused because the audit record could not be delivered |
| `rpc_intent` | Before a write tool call runs. In the `closed-all` fail mode, also before every tool call and resource read. If the server stops while the call runs, this record still shows that it was asked for | 1 |
| `auth_refused` | A request without valid credentials: missing or invalid token or key (401), missing scope, role or allowed calling app (403), or the identity provider could not be reached (503). It names the caller only when the identity provider issued the token; see [Who was refused](#who-was-refused) | 3 (401, 503), 4 (403) |
| `transport_refused` | A request on the MCP path refused for its `Origin` or `Host` header (before sign-in), or, after sign-in, for an unsupported protocol version, content type, body size, unreadable body or batch size | 3 before sign-in, 2 after |
| `rate_limited` | A request refused by the per-caller rate limit. `unmapped.mcp.count` is the number of messages it held | 3 |
| `checkpoint` | Every `MCP_AUDIT_CHECKPOINT_SEC` seconds (300 by default), only if anything was recorded since the last one | 1 |
| `stop` | The server is shutting down. The last record of a clean shutdown. When records follow it (a `sink_gap`, or a request that outlasted the drain), a second `stop` counts them in `unmapped.mcp.late_records` | 1 |
| `sink_gap` | AI SIEM could not take every record (its queue was full) and some were sent to standard output only. `unmapped.mcp.gap_from` and `gap_to` name the sequence numbers that did not go to AI SIEM. It is written once the queue has drained, so a gap still open at shutdown is named after the first `stop`, or not at all if the queue does not drain in time; see [Shutdown with a gap open](#shutdown-with-a-gap-open) | 4 |
| `audit_suppressed` | More than `MCP_AUDIT_AUTH_FAIL_PER_MIN` refusals (`auth_refused`, `transport_refused` and `rate_limited`) arrived in one minute. The limit is counted for each named caller, and once for all refusals that name nobody. The rest are not recorded one by one; this record counts them in `unmapped.mcp.count` | 3 |

These are not recorded: `/healthz`, `/readyz`, the OAuth metadata URLs, requests to any other path, `OPTIONS` and wrong-method requests, and JSON-RPC responses that a client sends back to the server.

### The record

Each record is an OCSF 1.10.0 API Activity event (`class_uid` 6003, `category_uid` 6). Every value is a string, a whole number, a boolean or an object: records hold no arrays, nulls or fractional numbers, so every copy can be read back and checked exactly. The OCSF text fields `severity`, `status` and `message` and the `resources` list are left out; the numeric `severity_id` and `status_id` and the scalar fields below carry the same information.

The server writes each record on one line of standard output, wrapped as `{"mcp_audit":"v1","record":{...}}`. The wrapper lets the cloud log routers pick out audit lines, and keeps the record's own `time` field from being taken over by a log service. Here is a read tool call by a user signed in with Entra ID, shown on several lines:

```json
{"mcp_audit":"v1","record":{
 "activity_id":2,"activity_name":"Read",
 "actor":{"application":{"uid":"<calling-app-id>"},"session":{"uid":"<sid>"},
          "user":{"org":{"uid":"<tenant-id>"},"type_id":1,"uid":"<object-id>"}},
 "api":{"operation":"tools/call","request":{"uid":"7"},"service":{"name":"mcp"},"version":"2025-06-18"},
 "category_uid":6,"class_uid":6003,"cloud":{"provider":"Azure"},
 "dst_endpoint":{"hostname":"<replica>","svc_name":"s1-secops-mcp-server"},
 "duration":1840,
 "http_request":{"http_method":"POST","url":{"path":"/mcp"}},
 "http_response":{"code":200},
 "metadata":{"correlation_uid":"<request-id>","event_code":"rpc","log_name":"mcp_audit",
   "product":{"name":"s1-secops-mcp-server","vendor_name":"SentinelOne","version":"<version>"},
   "sequence":1,"uid":"<uuid>","version":"1.10.0"},
 "severity_id":1,"src_endpoint":{"name":"not_recorded"},
 "status_code":"200","status_detail":"ok","status_id":1,
 "time":1767000000000,"type_uid":600302,
 "unmapped":{
   "chain":{"hash":"<64 hex>","instance":"<uuid>","prev":"<64 hex>","v":1},
   "mcp":{"access":"read","args":{"bytes":24,"hmac":"<64 hex>","key_id":"<8 hex>","names":"hours,query"},
          "auth_mode":"entra","batch_index":0,"batch_size":1,"grants":"mcp.access",
          "outcome":"ok","rpc":"tools/call","token_uti":"<uti>","tool":"powerquery_run","writes":false}}}}
```

### Fields

In the PII column, **No** means the value cannot identify a person. **Pseudonymous** means a stable opaque id: it names nobody, but whoever can read the identity provider's records can tell which person or app it belongs to, so it is personal data under GDPR. **Opt-in** means the field appears only when you turn it on.

| Field | Value | PII |
|---|---|---|
| `class_uid`, `category_uid` | 6003, 6 | No |
| `activity_id`, `activity_name` | 5 List for `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list`. 2 Read for `resources/read`, `prompts/get` and tool calls that do not write. For a write call: 4 Delete when the tool name contains `_delete` or `delete_`; 1 Create when it contains `_create`, `create_`, `_import`, `_ingest`, `post_alert`, `add_note` or `post_message`; for `s1_api_post`, the console API path or the GraphQL mutation decides (a new rule is Create, `deleteAlertNote` is Delete); otherwise 3 Update. 99 Other for everything else | No |
| `type_uid` | `600300 + activity_id` | No |
| `severity_id` | See the events table | No |
| `status_id` | 1 success, 2 failure, 0 unknown (`rpc_intent`, written before the outcome is known) | No |
| `status_detail` | The outcome, from the fixed list in [Outcomes](#outcomes) | No |
| `status_code`, `http_response.code` | The HTTP status, as text and as a number | No |
| `time` | When the record was made, in epoch milliseconds | No |
| `duration` | Milliseconds spent handling the message (`rpc` only) | No |
| `metadata.version` | `1.10.0`, the OCSF version | No |
| `metadata.product.name`, `.vendor_name`, `.version` | `s1-secops-mcp-server`, `SentinelOne`, the server version | No |
| `metadata.uid` | A random id per record. Copies of the same record share it, so it is the key for removing duplicates | No |
| `metadata.correlation_uid` | The HTTP request id. Every record of one request shares it | No |
| `metadata.sequence` | Position in this server process's chain, from 0 | No |
| `metadata.log_name` | `mcp_audit` | No |
| `metadata.event_code` | See the events table | No |
| `actor.user.uid` | Entra ID: the object id (`oid`, else `sub`). Okta: the user id (`uid`), or the client id when no user is behind the token. API key: `key:` and the first 16 hex characters of the key's SHA-256. No authentication (loopback only): `loopback`. A refusal that names nobody: `unauthenticated`. Server events: `server`. With `MCP_AUDIT_CALLER=hash`, Entra and Okta ids are replaced by `h:` and a keyed HMAC | Pseudonymous for Entra ID and Okta; No otherwise |
| `actor.user.type_id` | Entra ID and Okta: 1 user, 4 service (a token with no user behind it). 0 for API keys, for refusals that name nobody and when the token does not say which it is, 3 for server events | No |
| `actor.user.org.uid` | Entra tenant id (`tid`), or the Okta domain | No |
| `actor.application.uid` | The calling app's client id (`azp` or `appid`; `cid` for Okta) | No |
| `actor.session.uid` | The Entra sign-in session id (`sid`), when the token has one | Pseudonymous |
| `api.operation` | The JSON-RPC method; `audit/<event>` for server events and `mcp/http` for refused requests | No |
| `api.version` | The MCP protocol version the client sent, when the server supports it | No |
| `api.service.name` | `mcp` | No |
| `api.request.uid` | The JSON-RPC id when it is a number, a string of digits or a UUID; otherwise `h:` and a short hash | No |
| `api.response.error`, `api.response.code` | The outcome and the JSON-RPC error code, when the call did not succeed | No |
| `api.response.error_message` | The error text, secrets masked, at most 256 characters. Only with `MCP_AUDIT_ARGS=full` | Opt-in |
| `src_endpoint.name` | `not_recorded` | No |
| `src_endpoint.ip` | The client address. Only with `MCP_AUDIT_CLIENT_IP=truncate` (IPv4 to /24, IPv6 to /48) or `full` | Opt-in |
| `dst_endpoint.hostname`, `.svc_name` | The replica's host name and the server name | No |
| `http_request.http_method`, `http_request.url.path` | The HTTP method and the MCP path | No |
| `cloud.provider` | `MCP_AUDIT_CLOUD`, when set (the kits set it) | No |
| `unmapped.mcp.rpc` | The JSON-RPC method again. A method that is not an MCP method is stored as `h:` and a short hash | No |
| `unmapped.mcp.tool` | The tool name. A name the server does not offer is stored as `h:` and a short hash | No |
| `unmapped.mcp.target` | For `resources/read` and `prompts/get`: the resource URI or prompt name when the server offers it, else `h:` and a short hash | No |
| `unmapped.mcp.access`, `unmapped.mcp.writes` | How the tool is classified (`read`, `write`, `conditional`, `unclassified`) and whether this call writes | No |
| `unmapped.mcp.outcome` | The outcome | No |
| `unmapped.mcp.batch_index`, `batch_size` | The message's place in a JSON-RPC batch | No |
| `unmapped.mcp.auth_mode` | `entra`, `okta`, `bearer` or `none` | No |
| `unmapped.mcp.grants` | The configured scopes or app roles the token carried. For Okta, the scopes only: group names are not recorded | No |
| `unmapped.mcp.token_uti` | The Entra token id (`uti`) or Okta token id (`jti`) | Pseudonymous |
| `unmapped.mcp.args.names` | The argument names, sorted and comma separated, at most 512 characters. A name the tool's input schema does not declare is stored as `h:` and a short hash | No |
| `unmapped.mcp.args.bytes` | Size of the arguments, in bytes of canonical JSON | No |
| `unmapped.mcp.args.hmac`, `args.key_id` | The keyed fingerprint of the arguments and the id of the key; see [Argument fingerprint](#argument-fingerprint) | No |
| `unmapped.mcp.args.targets.<name>` | Write calls only: which object the call changes. `path` (without its query string), `udoId`, `id`, `alertId`, `caseId`, `ruleId`, `action`, `workflowId`, `scope`, each at most 200 characters; `workflowIds`, `accountIds` and `siteIds` as a comma-separated list of at most 1,000 characters, where `+N` at the end counts the ids that did not fit; `alertIds` and `caseIds` as a count | No (object ids) |
| `unmapped.mcp.args.full`, `args.truncated` | The arguments as canonical JSON with secrets masked, at most 4 KiB, and whether they were cut. Only with `MCP_AUDIT_ARGS=full` | Opt-in |
| `unmapped.mcp.count` | `rate_limited`: messages refused. `audit_suppressed`: refusals not recorded one by one. `stop`: requests still open | No |
| `unmapped.mcp.late_records` | The second `stop` record only: how many records were written after the first `stop`; see [How records reach AI SIEM](#how-records-reach-ai-siem) | No |
| `unmapped.mcp.gap_from`, `gap_to` | `sink_gap`: the sequence numbers that did not go to AI SIEM | No |
| `unmapped.mcp.stdout_dropped` | `checkpoint` and `stop`: records that could not be written to standard output | No |
| `unmapped.mcp.config.*` | `start` only: `auth_mode`, `entra_tenant` (Entra ID) or `okta_issuer` (Okta), `read_only`, `tools_listed`, `args_mode`, `caller_mode`, `client_ip`, `datasource`, `delivery`, `fail_mode`, `siem`, `hec_host` (the ingest host name only), `hec_key_shared`, and `config_sha256` over these values | No |
| `unmapped.chain.v`, `.instance`, `.prev`, `.hash` | The hash chain; see [The hash chain](#the-hash-chain) | No |

### Outcomes

`outcome`, `status_detail` and `api.response.error` use one fixed list:

`ok`, `tool_error`, `read_only_refused`, `write_refused`, `path_arg_refused`, `tool_not_found`, `method_not_found`, `invalid_request`, `dispatch_exception`, `audit_unavailable_refused`, `auth_missing`, `auth_invalid`, `auth_insufficient_scope`, `auth_idp_unavailable`, `origin_refused`, `host_refused`, `rate_limited`, `body_too_large`, `bad_content_type`, `bad_protocol_version`, `parse_error`, `busy`.

A few `bad_protocol_version` records are normal. Some AI apps first try a newer version of the protocol, and then connect with one the server supports. Each new connection can leave one such record.

Sign-in failures are mapped to these words from the server's own fixed messages, so no token text can reach a record.

## What identifies a caller

By default the records hold no names, e-mail addresses or IP addresses. Callers appear as pseudonymous ids, which are personal data under GDPR once joined with the directory; `MCP_AUDIT_CALLER=hash` replaces them with keyed hashes.

These are never recorded, in any mode: user names, user principal names, e-mail addresses and the other Entra name claims (`upn`, `unique_name`, `preferred_username`, `name`, `email`, `given_name`, `family_name`), the token's `ipaddr`, `onprem_sid`, `groups` and `wids` claims, the API key, the `Authorization` header, the User-Agent, request and response bodies, and tool output.

What identifies a caller is an opaque id:

- **Entra ID callers** appear as their object id, tenant id and calling-app id, plus the session id and token id when the token has them. An Entra administrator can find the person or app behind them in the Entra sign-in logs (filter on the user or service principal object id, or on the token's unique identifier). These ids are pseudonymous: they name nobody on their own, but they are personal data once joined with the directory. To keep even them out of the records, set `MCP_AUDIT_CALLER=hash`. The object id, session id and token id are then stored as a keyed HMAC, and only someone with the key can link a record to a person.
- **Okta callers** appear as their Okta user id, the Okta domain, the calling app's client id and the token id. An Okta administrator can open the user from the id or find it in the System Log. The token's `sub` claim is often an e-mail address, so it is not recorded, and neither are group names. `MCP_AUDIT_CALLER=hash` works the same way.
- **API key callers** appear as `key:` and the first 16 hex characters of the key's SHA-256. Keys are at least 32 characters, so the fingerprint cannot be turned back into the key. It stays the same when you reorder the keys in `MCP_BEARER_TOKENS`.

Write calls also record which object they change (`args.targets`): ids, paths and scopes, never free text such as names or notes. A console API path can contain the id of the object it changes, which for a few endpoints is a user account's id.

Caller-chosen text that the server cannot vouch for is stored as `h:` and a short hash: a JSON-RPC id that is not a number, a string of digits or a UUID, a method that is not an MCP method, a tool name the server does not offer, and an argument name the tool's input schema does not declare. So a client that used a person's name or e-mail address as an id or an argument name would not have it stored as is. The hash is keyed with the argument fingerprint key when the server has one (see below), so only someone with the key can confirm a guess; without a key, someone who guesses the text can confirm the guess.

### Who was refused

A refused sign-in names the person or app only when the identity provider vouched for the token: its signature, issuer and, for Entra ID, tenant are correct. The record then carries the same ids as an accepted call.

| Refused because | HTTP status | Names the caller |
|---|---|---|
| The person is in no allowed group, or the scope or app role is missing | 403 | Yes |
| The calling app is not on the allowed list | 403 | Yes, with the app's client id |
| The token is for another server, has expired or is not valid yet | 401 | Yes |
| No token, a malformed token, a bad signature, an unknown key, or another issuer or tenant | 401 | No: the claims could be anyone's |
| The identity provider cannot be reached | 503 | No |
| An access key that is not accepted | 401 | No |

The reply to the client never carries the id. A client that has not signed in yet is refused once with `auth_missing` and then signs in, so a few of those are normal.

### Tell AI apps apart

The records do not name the AI app, such as Claude Code or Grok, because what an app says about itself cannot be checked. They show what it signed in with. Give each app its own sign-in, and each one becomes a separate caller:

- **With an access key:** make one key per app, and list them all in `MCP_BEARER_TOKENS` or `MCP_WRITE_BEARER_TOKENS`. To find the caller id for a key, run this and add `key:` in front of the result:

  ```bash
  printf %s "$S1_SECOPS_MCP_KEY" | shasum -a 256 | cut -c1-16
  ```

- **With Okta or Entra ID:** create one app registration per AI app. Its client id is in `actor.application.uid`, and you still see which person used it.

To show names in a query or a dashboard, map the ids:

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' metadata.event_code='rpc'
| let app = actor.user.uid == 'key:<id 1>' ? 'Claude Code' : actor.user.uid == 'key:<id 2>' ? 'Grok Build' : 'Other'
| group requests=count(), changes=count(activity_name in ('Create','Update','Delete')) by app
| sort -requests
```

### Argument fingerprint

Tool arguments can hold anything a caller typed, including names and e-mail addresses inside a query. A plain hash of a short value, such as an alert id, can be confirmed by guessing. So by default (`MCP_AUDIT_ARGS=summary`) the server records the argument names, their size, and an HMAC-SHA256 of the arguments:

- The HMAC covers the arguments as canonical JSON (RFC 8785), so key order and spacing do not change it, but any change of value does: `24` and `"24"` give different fingerprints.
- The key is `MCP_AUDIT_ARGS_KEY` when set (at least 32 characters). Otherwise it is derived from the AI SIEM Log Write Key the server is given, with HKDF-SHA256 (no salt, info `s1-mcp-audit-args-v1`, 32 bytes). With neither, the server records only the names and the size.
- `args.key_id` is the first 8 hex characters of the key's SHA-256, so you can tell which key made a fingerprint after the key changes. A fingerprint made with the Log Write Key changes when you rotate that key; set `MCP_AUDIT_ARGS_KEY` if you want fingerprints that outlive key rotation.

Without the key, nobody can tell what the arguments were. With it, you can check whether a call with exact arguments was made. Save the arguments object from the tool call (the `arguments` value, not the whole request) in a file, read the key into the environment without putting it on the command line, and compute the fingerprint:

```bash
read -rs MCP_AUDIT_HEC_TOKEN && export MCP_AUDIT_HEC_TOKEN
node mcp/s1-secops-mcp/http/tools/audit-verify.mjs hash-args --hec-key-env MCP_AUDIT_HEC_TOKEN args.json
```

Use `--key-env MCP_AUDIT_ARGS_KEY` instead when the server has `MCP_AUDIT_ARGS_KEY`. The output is `{"hmac":"...","key_id":"..."}`; the call was made with these arguments if a record has the same `args.hmac` and `args.key_id`.

### Opt-ins and their risk

| Setting | What it adds | Risk |
|---|---|---|
| `MCP_AUDIT_ARGS=full` | `args.full`, the arguments with secrets masked (up to 4 KiB), and `api.response.error_message` | Arguments can hold personal data: names and addresses in queries, notes written to cases or alerts. Every copy then holds them, and a locked write-once copy keeps them until its retention ends |
| `MCP_AUDIT_CLIENT_IP=truncate` or `full` | `src_endpoint.ip`, from the connection, or with `MCP_TRUST_PROXY=true` the last entry of `X-Forwarded-For` (the one your proxy added) | A full IP address is personal data. Which `X-Forwarded-For` entry holds the client depends on the platform in front of the server, and without a proxy that sets the header, `MCP_TRUST_PROXY=true` records whatever address the client puts in it |

`MCP_AUDIT_ARGS=none` keeps only the argument names. `MCP_AUDIT_CALLER=hash` removes the pseudonymous Entra ID and Okta ids, as above.

## The hash chain

Every server process starts its own chain:

1. At start it picks a random `instance` id. The first record, `start`, has sequence 0 and `prev` of 64 zeros.
2. Each record gets the next sequence number and, in `prev`, the hash of the record before it.
3. `hash` is the SHA-256 of the record's canonical JSON (RFC 8785) without the `hash` field itself.

Because the hash is over canonical JSON, a copy that reorders keys, prints `12` as `12.0`, or flattens nested fields still checks out once it is read back. The server's own canonical form and the verifier's are the same code, [`mcp/s1-secops-mcp/http/lib/audit-canon.js`](../../../mcp/s1-secops-mcp/http/lib/audit-canon.js).

**What the chain shows**, for each instance, within the records you have: a changed record (its hash does not match), a removed or inserted record (a gap in the sequence or a `prev` that does not match), and reordering.

**What it does not show:**

- **Records cut from the start.** The verifier cannot tell records removed from the start of a copy from records outside the time range you exported, so it does not report them as a gap; it reports only that the instance does not start with `start`. A copy that passes without `start` is not proven complete: widen the range to include sequence 0, or compare it with another copy.
- **Records cut from the end.** If the last records of an instance are missing, nothing after them points back. A clean shutdown ends with `stop` (see [Shutdown with a gap open](#shutdown-with-a-gap-open) for the one exception), and `checkpoint` records appear while the server is busy, so a missing `stop` on an instance that is no longer running is worth a look. Comparing two copies also helps.
- **Who wrote the records.** The chain has no secret and no signature. Someone who can write to the same AI SIEM scope could write a whole made-up instance with a valid chain. Keeping the audit key in a site of its own (below) prevents that, and the instance ids in the AI SIEM should match those in the cloud log copy, which the platform writes.
- **Order across replicas.** Each replica has its own chain. Merge replicas by `time`.
- **A compromised server.** A process that is under someone else's control can write whatever it likes.

## Where the records go

| Copy | When | Notes |
|---|---|---|
| Standard output | Always, unless `MCP_AUDIT=false` | One wrapped line per record. The platform's log service keeps it: Log Analytics on Azure, CloudWatch Logs on AWS, Cloud Logging on Google Cloud, `docker logs` on a local install. The server's operational log stays on standard error |
| AI SIEM, over HEC | When the server has an ingest URL and a Log Write Key (`MCP_AUDIT_SIEM=auto`, the default). With `on`, the copy is required: the server does not start without a valid URL and key. The deployment kits set `on` by default | Stored as `dataSource.name='SelfHosted SecOps MCP Audit Logs'` in the scope of the key |
| Write-once copy | Optional, set up by a deployment kit | Written by the cloud's own log routing, outside the server's control; see [Write-once copies](#write-once-copies) |

### How records reach AI SIEM

The server sends records to the HEC `/event` endpoint:

```text
POST https://ingest.<region>.sentinelone.net/services/collector/event?isParsed=true&dataSource.name=SelfHosted%20SecOps%20MCP%20Audit%20Logs&dataSource.vendor=SentinelOne%20SecOps%20MCP&dataSource.category=security
Authorization: Bearer <Log Write Key>
Content-Type: application/json
Content-Encoding: gzip
```

Each line of the body is `{"event":<record>,"host":"<replica>","source":"s1-secops-mcp-audit","time":<seconds>}`. The record is sent exactly as it was hashed. AI SIEM stores the envelope's `time` as `timestamp` and `host` as `serverHost`, and flattens the record's nested fields to dotted names such as `metadata.sequence`. Fields that AI SIEM adds of its own, such as `dataSource.*` and `severity`, sit outside the record, so the verifier ignores them.

The three `dataSource` parameters (`name`, `vendor` `SentinelOne SecOps MCP` and `category=security`) put the records in the **XDR** view of Event Search as well as in **All Data**, where XDR labels the OCSF fields (class, category, type, operation, product, severity and status). The data source name appears in the view's product filter. The list's **Severity** column shows the severity AI SIEM gives OCSF events it ingests, which is Medium for every audit record; to sort or filter by the record's own severity, use `severity_id` (see the events table), for example `severity_id >= 3` for writes and refusals.

![Event Search in the XDR view: the product filter lists SelfHosted SecOps MCP Audit Logs, and the server's records are listed with their time and data source](images/audit/01-xdr-list.png)

Open a record to see its fields. XDR labels the OCSF fields (Operation `Tools Call`, Class ID 6003, Category ID 6, Severity ID, Status ID); the MCP details and the hash chain are under `unmapped.*`.

- **Batches.** A batch goes out at 100 records (`MCP_AUDIT_BATCH_MAX`), at 512 KiB, or `MCP_AUDIT_FLUSH_MS` (2 seconds) after its oldest record. One request is in flight at a time, so batches arrive in order.
- **Success** is HTTP 2xx with `code` 0 in the response body. Only then does a record leave the queue.
- **Retries.** Network errors, timeouts, 408, 5xx and any other `code` are retried with backoff from 1 to 30 seconds. 429 waits for `Retry-After`, at most 30 seconds. Other 3xx and 4xx answers (a wrong key or URL) mark the sink unhealthy, and it tries again every 60 seconds. Redirects are not followed, so the key is never sent to another host. Retries can store a record twice, because HEC does not remove duplicates; both copies have the same `metadata.uid`, and the queries below and the verifier count each record once.
- **Queue.** Up to `MCP_AUDIT_QUEUE_MAX` records (10,000) and 16 MiB wait while AI SIEM cannot be reached. When it is full, records still go to standard output and the chain carries on. Once the queue has drained, a `sink_gap` record names the sequence numbers that went to standard output only (at shutdown, see [Shutdown with a gap open](#shutdown-with-a-gap-open)).
- **Health.** The server writes `audit sink: healthy` to standard error when AI SIEM first accepts a batch, and `audit sink: unhealthy (<status>/<code>)` when it stops accepting them. The line holds the HTTP status and body code only, never the key or a body. The deployment kits' `status` command reads it.
- **Shutdown.** On SIGTERM the server stops taking connections, waits up to `MCP_AUDIT_DRAIN_MS` (3 seconds), or `MCP_SHUTDOWN_GRACE_MS` (4 seconds) while tool calls are running, for requests in flight, writes `stop`, sends what is queued for up to `MCP_AUDIT_SHUTDOWN_MS` (5 seconds), waits for standard output to finish, and exits. With the default budgets it always exits within 9.5 seconds, inside Cloud Run's 10-second grace period; larger budgets move that limit to `MCP_AUDIT_SHUTDOWN_MS` plus the larger of `MCP_AUDIT_DRAIN_MS` and `MCP_SHUTDOWN_GRACE_MS`, plus half a second, and the server warns at start when they do. If records are written after `stop`, such as a `sink_gap` or the record of a request that outlasted the drain, a second `stop` counts them in `unmapped.mcp.late_records`, so a clean shutdown still ends with `stop`. Records still queued when the time runs out are counted in one line on standard error; they are in the standard output copy.

#### Shutdown with a gap open

If the queue was full and has not yet drained when the server shuts down, the `stop` record is one of the records that skip AI SIEM:

- **The queue drains in time.** The `sink_gap` record is written after the first `stop`, names the range up to and including it, and a second `stop` follows; both are sent to AI SIEM in the time left. The verifier reports the gap as explained; the first `stop` is in the standard output copy.
- **The queue does not drain in time.** No `sink_gap` record is written. The AI SIEM copy of that instance ends early, without `stop`, and nothing in it names the missing tail. Every record is in the standard output copy.

### Setting up AI SIEM

1. **Create a Log Write Key in a site of its own.** In the console, open **Policies and settings > AI SIEM > API Keys** and create a Log Write key (no API creates one). A key writes only into the scope it was created in. Create it in a site that no other ingest key writes to, so rows sent with any other key cannot land where you read the audit trail.
2. **Set the retention of that site.** AI SIEM keeps third-party data for 14 days unless the site has a Data Retention Add-on (**Policies and settings > Scopes > Sites > Edit Site > Add-ons**). Choose one that matches your audit policy. The deployment kits cannot set it. Searching data older than a year needs the Long Range Query add-on.
3. **Give the key and the ingest host to the server**: `MCP_AUDIT_HEC_TOKEN` and `MCP_AUDIT_HEC_URL=https://ingest.<region>.sentinelone.net`, with no path. The deployment kits ask for both. For a server you run yourself, see [Self-host behind a reverse proxy](self-hosting-reverse-proxy.md#audit-trail).
4. **Do not reuse the key as `S1_HEC_TOKEN`.** That variable belongs to the `hec_ingest` tool, which writes any JSON a caller gives it. With write enabled, a caller could then add rows that look like audit records. When the audit key equals `S1_HEC_TOKEN` and write is enabled, the server warns at start and records `hec_key_shared=true` in the `start` record.
5. **Check that records land**, with the count query below, in the scope of the key. An upload with a key from another scope can be answered with success while its records are dropped, so the query, not the `healthy` line, shows that records arrive.

## Dashboard

[`sdl-dashboard/examples/mcp-audit-trail.json`](../skills/sdl-dashboard/examples/mcp-audit-trail.json) shows the audit trail as a dashboard in AI SIEM. It answers the three questions people ask about an AI client that works in the console: where the servers run, who used them, and what they did.

![Overview tab: requests, tool calls, callers, servers, changes and refusals, requests over time, and the flow from cloud to sign-in to tool to result](images/audit/02-dashboard-overview.png)

| Tab | What it answers |
|---|---|
| **Overview** | How much is my AI doing, through which cloud and sign-in method, and how does it end? |
| **Where it runs** | Which servers do I have, on which version, and which of them can make changes? |
| **Who used it** | Which people, apps and access keys called, when, and how far did each one reach? |
| **What it did** | Which tools ran, what was created, updated or deleted, and what was the target? |
| **What was refused** | Which requests were turned away, why, and is the number rising? |
| **Health and trust** | Is the log complete, and how quickly do the tools answer? |

### Add it to your console

Ask your AI client, with write enabled on the server it uses:

```text
Deploy sdl-dashboard/examples/mcp-audit-trail.json as a dashboard called "MCP Audit Trail" in the scope of my audit Log Write Key.
```

Without write access, create an empty dashboard in the console and paste the file into its JSON editor.

- The dashboard reads `dataSource.name='SelfHosted SecOps MCP Audit Logs'`. If you set `MCP_AUDIT_DATASOURCE_NAME`, replace the name in the file first.
- It opens on the last 7 days. The filters at the top of each tab narrow every panel to one cloud, sign-in method, server, caller or tool.
- People appear by the user ID that Entra ID or Okta gives them, and access keys by their fingerprint. Look up an ID in your identity provider to put a name to it. With `MCP_AUDIT_CALLER=hash`, callers appear as keyed hashes.
- **Target** in the change list is filled when a call names a path or an ID. A call that creates something new often has none, and shows `Not listed`.
- **Health and trust** shows missing sequence numbers. It does not check the hashes; use the [verifier](#verifying-the-chain) for that.

### The other tabs

<details>
<summary>Where it runs</summary>

![Where it runs tab: servers, clouds, versions and starts, requests by cloud and by server, and the flow from cloud to version to tool access](images/audit/03-dashboard-where-it-runs.png)

</details>

<details>
<summary>Who used it</summary>

![Who used it tab: people, access keys and apps, the flow from caller to tool to result, and when each caller was active](images/audit/04-dashboard-who-used-it.png)

</details>

<details>
<summary>What it did</summary>

![What it did tab: reads, creates, updates and deletes, tools by number of calls, tool family by action, and changes over time](images/audit/05-dashboard-what-it-did.png)

</details>

<details>
<summary>What was refused</summary>

![What was refused tab: refused sign-ins, blocked tool calls and rejected requests, with the reason for each](images/audit/06-dashboard-refused.png)

</details>

<details>
<summary>Health and trust</summary>

![Health and trust tab: delivery gaps, suppressed records and unfinished changes at zero, response times, and records by type](images/audit/07-dashboard-health.png)

</details>

## Finding records

Run these in the AI SIEM in the scope of the Log Write Key. `tag != 'logVolume'` leaves out the ingest-metering rows that AI SIEM writes under the same data source name. Change `SelfHosted SecOps MCP Audit Logs` if you set `MCP_AUDIT_DATASOURCE_NAME`.

Count the records (each record once, however often it was delivered):

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' | group n=count() by metadata.uid | group records=count()
```

Write calls, latest first (`rpc` only: each write also has an `rpc_intent` record, without an outcome, written before it ran):

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' metadata.event_code='rpc' unmapped.mcp.writes=true
| columns timestamp, actor.user.uid, unmapped.mcp.tool, unmapped.mcp.outcome, unmapped.mcp.args.targets.path
| sort -timestamp
| limit 200
```

Calls per caller and tool:

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' metadata.event_code='rpc' unmapped.mcp.rpc='tools/call'
| group calls=count() by actor.user.uid, unmapped.mcp.tool
| sort -calls
| limit 200
```

Refused sign-ins:

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' metadata.event_code='auth_refused'
| group n=count() by unmapped.mcp.outcome, http_response.code
```

People and apps refused at sign-in:

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' metadata.event_code='auth_refused' !(actor.user.uid in ('unauthenticated'))
| group n=count(), last=max(timestamp) by actor.user.uid, actor.application.uid, unmapped.mcp.outcome
| sort -n
| limit 100
```

Records that did not go to AI SIEM:

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' metadata.event_code='sink_gap'
| columns timestamp, unmapped.chain.instance, unmapped.mcp.gap_from, unmapped.mcp.gap_to
```

Server processes, with their first and last sequence number (`n` counts duplicates too, so compare it with the range only as a first look; the verifier gives the exact answer):

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume'
| let s = number(metadata.sequence)
| group first=min(s), last=max(s), n=count(), started=min(timestamp), ended=max(timestamp) by unmapped.chain.instance, dst_endpoint.hostname
| sort -ended
```

The field names in these queries are the record's own, as the server sends them. AI SIEM stores a field whose name it reserves with `_` added, and may return numbers and booleans as text. Before relying on a query, look at the fields of one stored record and adjust the names or the `true` and number comparisons to match.

### Exporting records for the verifier

To check the chain of the AI SIEM copy, export every field of the records. The `| columns` list must name every field a record can hold: a field left out makes that record fail the hash check.

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume'
| columns activity_id, activity_name, actor.user.uid, actor.user.type_id, actor.user.org.uid,
  actor.application.uid, actor.session.uid, api.operation, api.version, api.service.name,
  api.request.uid, api.response.code, api.response.error, api.response.error_message,
  category_uid, class_uid, cloud.provider, dst_endpoint.hostname, dst_endpoint.svc_name,
  duration, http_request.http_method, http_request.url.path, http_response.code,
  metadata.correlation_uid, metadata.event_code, metadata.log_name, metadata.product.name,
  metadata.product.vendor_name, metadata.product.version, metadata.sequence, metadata.uid,
  metadata.version, severity_id, src_endpoint.name, src_endpoint.ip, status_code,
  status_detail, status_id, time, type_uid,
  unmapped.chain.v, unmapped.chain.instance, unmapped.chain.prev, unmapped.chain.hash,
  unmapped.mcp.rpc, unmapped.mcp.tool, unmapped.mcp.target, unmapped.mcp.access,
  unmapped.mcp.writes, unmapped.mcp.outcome, unmapped.mcp.batch_index, unmapped.mcp.batch_size,
  unmapped.mcp.auth_mode, unmapped.mcp.grants, unmapped.mcp.token_uti,
  unmapped.mcp.args.names, unmapped.mcp.args.bytes, unmapped.mcp.args.hmac,
  unmapped.mcp.args.key_id, unmapped.mcp.args.full, unmapped.mcp.args.truncated,
  unmapped.mcp.args.targets.path, unmapped.mcp.args.targets.udoId, unmapped.mcp.args.targets.id,
  unmapped.mcp.args.targets.alertId, unmapped.mcp.args.targets.caseId,
  unmapped.mcp.args.targets.ruleId, unmapped.mcp.args.targets.action,
  unmapped.mcp.args.targets.workflowId, unmapped.mcp.args.targets.workflowIds, unmapped.mcp.args.targets.scope,
  unmapped.mcp.args.targets.accountIds, unmapped.mcp.args.targets.siteIds,
  unmapped.mcp.args.targets.alertIds, unmapped.mcp.args.targets.caseIds,
  unmapped.mcp.count, unmapped.mcp.gap_from, unmapped.mcp.gap_to, unmapped.mcp.stdout_dropped,
  unmapped.mcp.late_records,
  unmapped.mcp.config.args_mode, unmapped.mcp.config.auth_mode, unmapped.mcp.config.caller_mode,
  unmapped.mcp.config.client_ip, unmapped.mcp.config.config_sha256, unmapped.mcp.config.datasource,
  unmapped.mcp.config.delivery, unmapped.mcp.config.entra_tenant, unmapped.mcp.config.fail_mode,
  unmapped.mcp.config.hec_host, unmapped.mcp.config.hec_key_shared, unmapped.mcp.config.okta_issuer, unmapped.mcp.config.read_only,
  unmapped.mcp.config.siem, unmapped.mcp.config.tools_listed
| limit 50000
```

Save the result as JSON. The verifier reads the PowerQuery API response (`{"data":{"columns":[...],"values":[...]}}`) and JSON rows with dotted field names. For a console export, check that the verifier finds records in it; if it reports none, use the PowerQuery API response instead. Check also that the export holds every row: if the query returns as many rows as the `limit`, or the `limit` is refused, export a shorter time range. Export a busy trail one day at a time and pass all the files to the verifier together: it removes duplicates across files. Empty fields come back as nulls, which the verifier ignores.

## Verifying the chain

The verifier is a Node script with no dependencies. It runs offline on any copy:

```bash
node mcp/s1-secops-mcp/http/tools/audit-verify.mjs [--format auto|lines|azure|gcp|sdl] [--copy auto|siem|platform] [--partial] [--json] <file|dir|->...
node mcp/s1-secops-mcp/http/tools/audit-verify.mjs --compare <copyA> <copyB> [--format ...] [--json]
```

Directories are read recursively and `.gz` files are unpacked. `--format auto` (the default) finds the records in any of these:

| Format | Copy |
|---|---|
| `lines` | Standard output (`docker logs s1-secops-mcp 2>/dev/null > audit.jsonl`), CloudWatch Logs exports and the AWS write-once objects: one wrapped record per line |
| `azure` | Azure Monitor resource-log files, such as the write-once copy's blobs: the console line sits in a text property of each entry, and the verifier looks through the text properties for it rather than relying on one property name |
| `gcp` | Cloud Logging exports, such as the Google Cloud write-once objects: log entries one per line or as a JSON array, with the record in `jsonPayload.record` |
| `sdl` | An AI SIEM export with dotted field names, as above. Names renamed with `_` and numbers or booleans returned as text are turned back into the record's own form |

Two options say what kind of copy it reads:

- `--copy siem` is the AI SIEM copy, where a gap that a `sink_gap` record covers is explained. `--copy platform` is the standard output, cloud log or write-once copy: those get every record, so any gap there fails, even one a `sink_gap` covers. `auto` (the default) treats records read from the `{"mcp_audit":...}` wrapper, which only the platform copies carry, as `platform` and the rest as `siem`.
- `--partial` says the copy is a time slice, so an instance may begin after its `start` record. Without it, an instance that does not begin with `start` fails, because records removed from the head of a copy leave no gap to find.

For each instance, after removing duplicates by `metadata.uid`, it checks that sequence numbers follow on, that each `prev` matches the hash of the record before, and that each hash matches the record. It prints, per instance, the sequence and time range, whether the chain starts with `start` and ends with `stop`, any gaps, and the sequence numbers of any mismatch. It never prints record content.

| Exit code | Meaning |
|---|---|
| 0 | Every check passed |
| 1 | A hash mismatch, a broken link, two different records with one sequence number or one `metadata.uid`, a gap that is not explained, or (without `--partial`) an instance that does not begin with `start` |
| 2 | The input could not be read, or held no audit records |

Reading the result:

- **Gap explained by `sink_gap`** (AI SIEM copy). AI SIEM did not get those records because its queue was full; they are in the standard output copy. Check that copy for the same range.
- **Gap not explained.** Records are missing from this copy. Compare it with another copy to see whether they were never written or were removed. In a platform copy a gap is never explained, even when a `sink_gap` covers it: the verifier says so, since that copy should hold every record.
- **Does not start with `start`.** The export began after the instance started, or the first records were removed from this copy; the verifier cannot tell which. Without `--partial` this fails. With it, records before the first one held are not checked, so exit code 0 does not show that the copy is complete. Widen the time range to include them, or compare with another copy.
- **Does not end with `stop`.** The instance is still running, it was stopped without a clean shutdown, it shut down with a gap open and the queue did not drain in time (the AI SIEM copy then ends early; see [Shutdown with a gap open](#shutdown-with-a-gap-open)), or the end of the trail is missing from this copy.
- **Hash mismatch or broken link.** The record at that sequence number differs from what the server wrote, or a record was removed or inserted just before it.

`--compare` reads two copies, for example the AI SIEM export and the cloud log copy, and lists the `(instance, sequence)` pairs whose records differ. It exits 1 only when a record is in both copies with different content. Records found in one copy only are counted, since copies usually cover different time ranges.

## Fail modes

`MCP_AUDIT_FAIL_MODE` decides what happens to calls when AI SIEM cannot take the audit record:

| Mode | Behaviour |
|---|---|
| `open` (default) | Calls go ahead. Every record still goes to standard output, the queue keeps what it can, and a `sink_gap` record names anything that missed AI SIEM. Write calls still get an `rpc_intent` record first, without waiting for it |
| `closed-write` | Before a write tool call runs, its `rpc_intent` record must be acknowledged by AI SIEM within `MCP_AUDIT_CONFIRM_TIMEOUT_MS` (5 seconds). If it is not, because AI SIEM cannot be reached, the sink is unhealthy or the queue is full, the call is not run and the caller gets `Error: refused: the audit log could not be written. No change was made.` The refusal is recorded as `audit_unavailable_refused`. Read calls go ahead |
| `closed-all` | The same for every tool call and resource read. Other methods, such as `initialize`, `tools/list`, `ping` and `prompts/get`, stay available |

The closed modes need the AI SIEM copy: the server does not start in a closed mode without an ingest URL and key. An unhealthy sink refuses straight away, without waiting for the timeout.

`MCP_AUDIT_DELIVERY=sync` makes each reply wait, for up to `MCP_AUDIT_SYNC_TIMEOUT_MS` (1.5 seconds), until AI SIEM has acknowledged that request's records. The Google Cloud kit sets it, because Cloud Run gives an instance CPU only while it handles a request. While the sink is unhealthy, replies do not wait.

## Write-once copies

Each deployment kit can keep a write-once copy of the audit trail in the cloud's own storage with `--audit-worm-days N`. The cloud's log routing writes it, not the server, so the server's identity cannot change or delete it. The copy is off by default, starts unlocked so that you can test it and remove it, and is locked with `--audit-worm-lock`. For production, run it unlocked for a test period, then lock it.

| Cloud | What is copied | Delay | Locked | Details |
|---|---|---|---|---|
| Azure | Everything the container prints, operational lines included | Up to 90 minutes, in hourly blobs | A locked container retention policy: blobs, container, account and resource group cannot be deleted until retention ends | [deploy/azure: Write-once copy](../../../mcp/deploy/azure/README.md#write-once-copy) |
| AWS | Audit lines only | The Firehose buffer, 300 seconds by default | S3 Object Lock compliance mode for records written after locking; governance mode before | [deploy/aws: Write-once copy](../../../mcp/deploy/aws/README.md#write-once-copy) |
| Google Cloud | Audit lines only | Hourly batches; the first files can take two to three hours | A locked bucket retention policy, with a lien on the project | [deploy/gcp: Write-once copy in Cloud Storage](../../../mcp/deploy/gcp/README.md#write-once-copy-in-cloud-storage) |

A locked copy cannot be removed by anyone until its retention ends, so it keeps whatever the records hold. By default that is pseudonymous caller ids and no names, e-mail addresses or IP addresses; a server run with `MCP_AUDIT_ARGS=full` or `MCP_AUDIT_CLIENT_IP` puts the opted-in data into a locked copy for its whole retention.

On AWS, Firehose writing into a bucket with a default Object Lock retention is not described in the AWS documentation; check it once in your account as the AWS kit's README shows before you rely on it. On Azure, Microsoft documents resource logs as not completely lossless; compare the copy with the AI SIEM by sequence number.

## Limits

- **AI SIEM storage.** The Singularity Data Lake documents ingested events as read-only, with no customer API to change or delete them, and deletes them when the site's retention period ends (14 days without a Data Retention Add-on). SentinelOne Support can hide accidentally ingested events from search on request, and users with the Manage permission for SDL parsers or log processing can change or drop records before they are stored. The chain shows a changed record as a hash mismatch and a dropped one as a gap. The documentation does not describe a write-once attestation for the Data Lake; when your auditors need one, add a write-once copy.
- **Records you test with stay.** Records sent to AI SIEM, test records included, stay until the site's retention ends.
- **Acknowledged is not the same as stored where you look.** An upload with a key minted for another scope can be answered with success while its records are dropped. Use the count query to confirm.
- **One chain per process.** Each replica and each restart starts a chain of its own, and nothing orders records across them except `time`.
- **No signature.** The chain shows changes but not who wrote a record. Keep the audit key in a site of its own and away from `S1_HEC_TOKEN`, and cross-check instance ids with a copy the platform writes.
- **Gaps in fail-open mode.** When AI SIEM is unreachable for longer than the queue can hold, its copy has gaps. Each is named by a `sink_gap` record once the queue drains, except a gap still open when the server shuts down and the queue does not drain in time: that one is named nowhere in AI SIEM, and the records are in the standard output copy. If standard output cannot be written, `stdout_dropped` in the next `checkpoint` and in `stop` counts the lost lines.
- **The end of a crashed instance.** Records written just before a crash can be missing from every copy, and nothing points at them. `checkpoint` and `stop` records bound how much that can be.
- **Refusal floods.** Beyond `MCP_AUDIT_AUTH_FAIL_PER_MIN` refusals a minute, refusals are counted, not recorded one by one. Each named caller has its own limit, so a flood of anonymous requests does not hide a refused person.
- **Long lines.** Container log drivers can split very long lines. The server keeps each line under `MCP_AUDIT_RECORD_MAX` (12 KiB by default) by shortening the opt-in text fields, the only fields that can grow large.
- **Pseudonymous ids are personal data.** Entra object, session and token ids and Okta user and token ids name nobody on their own, but they identify a person when joined with the directory. Use `MCP_AUDIT_CALLER=hash` where that matters.
