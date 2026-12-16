# Scope guard

A console token can reach one account or many. A global or multi-account token reaches every
account it is authorized for. On such a token, a query, alert listing or inventory call with no
scope runs across all of those accounts at once. On a large tenant that is a heavy request fanned
out to every account.

s1-secops-mcp asks the token what it reaches and then requires a scope where it matters.

## What the server does

When a guarded tool is first called, the server reads `GET /web/api/v2.1/user` (the token's scope
and roles) and `GET /web/api/v2.1/accounts?countOnly=true` (how many accounts it reaches). It keeps
the answer for five minutes, so accounts added to the token are picked up.

| Token | Call | Result |
|---|---|---|
| Reaches one account (account-level or site-level token) | any | Runs unchanged |
| Reaches more than one account | names an account, a site or a list | Runs. `scopeApplied.guard` reports the mode, the scope and the ids (`accountIds` and `accountCount` for the PowerQuery and Data Lake tools) |
| Reaches more than one account, up to `S1_MAX_TENANT_ACCOUNTS` | names no scope | Refused before any request with `scope_required`. The error lists the reachable accounts (id and name) |
| Reaches more than `S1_MAX_TENANT_ACCOUNTS` accounts | names no scope | Refused with `tenant_wide_blocked` |
| Reaches more than one account, up to `S1_MAX_TENANT_ACCOUNTS` | `"all"` | Runs across every account |
| Reaches more than `S1_MAX_TENANT_ACCOUNTS` accounts | `"all"` | Refused with `tenant_wide_blocked`, unless the operator set `S1_ALLOW_TENANT_WIDE=true` |

If the server cannot read how many accounts the token reaches, a call with no scope is refused and
a scoped call runs. `"all"` is refused too, unless `S1_ALLOW_TENANT_WIDE=true`. The server tries
again on the next call.

A list of more accounts or sites than `S1_MAX_TENANT_ACCOUNTS` is refused on any token, unless the
operator set `S1_ALLOW_TENANT_WIDE=true`.

## How to give a scope

| Tools | Scope argument |
|---|---|
| `powerquery_run`, `powerquery_enumerate_sources` | `scope`: `"<accountId>"`, `"<accountId>:<siteId>"`, `"<a1>,<a2>"` or `"all"` |
| `powerquery_schema_discover`, every `sdl_*` tool | `scope`: `"<accountId>"`, `"<accountId>:<siteId>"` or `"all"` |
| `uam_list_alerts`, `case_list` | `scopeIds`, with `scopeType` `"ACCOUNT"` (the default) or `"SITE"`, or `["all"]` |
| `asset_inventory_counts`, `asset_inventory_search`, `asset_inventory_filter_values` | `scope`: `{"scopeType": "ACCOUNT" or "SITE", "scopeIds": [...]}`, or `"all"` |
| `ha_list_workflows`, `ha_import_workflow`, `ha_export_workflow` | `accountIds` or `siteIds`, or `accountIds: "all"` |
| `dac_export` | `filters.accountIds` or `filters.siteIds`, or `filters.accountIds: "all"`. Rule ids (`filters.ids`) or group ids (`filters.groupIds`) need no account scope |

An account list in `powerquery_run` is sent as `tenant: false` with `accountIds`. A list has no
single S1-Scope header, and without that header `| dataset` and `| lookup` can find no lookup
table. Use one account when the query reads a lookup table.

`ha_import_workflow` imports into one account or site, so it refuses `"all"`.

Tools that address one object by id (an alert, a case, a workflow), threat-intelligence tools, and
`hec_ingest` (its Log Write Key fixes the destination) are not guarded. An `s1_api_post` to
`/sdl/v2/api/queries` follows the `powerquery_run` rule: on a multi-account token it needs
numeric `accountIds` (up to the cap) and `tenant: false`. Encoded or unusual spellings of that path
are held to the same rule. Other `s1_api_get` and `s1_api_post` requests are not refused. On a
multi-account token these carry a `scopeWarning` when they name no account, site, group or agent
filter: a request to `agents`, `threats` or `cloud-detection/alerts` (a query string in the path
counts; a path to one object by id does not get the warning), and a console GraphQL query sent with
`s1_api_post`. GraphQL mutations do not get the warning. The warning also appears when the token's
reach cannot be read.

Account and site ids in a scope must be numeric. A blank value counts as no scope, and `"all"`
cannot be combined with ids.

`lib/scope-guard.js` lists every tool and its class, and a test fails if a tool is missing.

## Settings

| Setting | Default | Effect |
|---|---|---|
| `S1_SCOPE` | unset | The default scope, `"<accountId>"` or `"<accountId>:<siteId>"`. On a multi-account token it applies to every guarded tool; on a one-account token only the PowerQuery and Data Lake tools read it. `"all"` skips it for one call |
| `S1_MAX_TENANT_ACCOUNTS` | `100` | The most accounts a call may cover. Exactly this many is allowed |
| `S1_ALLOW_TENANT_WIDE` | unset | `true` allows `"all"` and account lists above the cap. A call with no scope is still refused. An operator setting in the server's environment; no tool can set it |

`s1-secops-mcp setup` offers to store `S1_SCOPE` when the token reaches more than one account.

The skill scripts (`pq.py`, `lrq_sliced.py`, `inspect_source.py` and the SDL client) apply the same
rules. They read `S1_SCOPE` from the environment, or from the OS keychain where `setup` stores it,
and keep the token's reach for five minutes. A list over the cap is refused as `invalid_scope`. On
a site-level token, when the launch that names the account is refused, `pq.py` and `lrq_sliced.py`
rerun it with `tenant: true` and the `site.id` filter. A site scope on a query that opens with
`| join`, `| union`, `| datasource` or `| dataset` is refused by the scripts.

## For Claude

On a multi-account token, ask the user which account or site to use, then pass it. Never pick one
yourself. Use `"all"` only when the user explicitly asks for every account.
