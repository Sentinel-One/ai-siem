# Deploying, validating, and troubleshooting a dashboard

Deployment via the SDL API (udoId and CAS guard, duplicate handling), the pre-deploy parallel load test and verification, the escalation ladder for a hung dashboard, and the full pre-deploy checklist. Referenced from `SKILL.md`.

Every step below runs through the `s1-secops-mcp` MCP tools, which run on the user's machine and work from a client sandbox too. The `sdl-api` skill's Python client (`SDLClient`) exposes the same operations under snake_case names for host-only scripts (a local shell); it cannot reach the tenant from a client sandbox such as Claude Cowork's.

## Choosing a deployment route

Two routes. Pick by what you need, not by habit.

| Route | Use when | MCP call (host-only Python) |
|---|---|---|
| **Create at a scope** | Creating a new dashboard at any scope, including a site from an account-scoped token (`scope: "<accountId>:<siteId>"`). **Default, and the only way to deploy to a site.** | `sdl_create_dashboard {name, config, isPublic: true, scope}` (`create_dashboard`) |
| **Config file by udoId** | Updating an existing dashboard's full config with a CAS guard | `sdl_put_file {udoId, content, expectedVersion}` (`put_config_file`) |

`sdl_create_dashboard` takes the whole document as one `config` string and is the path the console itself uses. `sdl_put_file` is the raw config-file layer underneath; only it exposes the numeric version needed for optimistic locking.

`sdl_share_dashboard` (`share_dashboard`) shares a dashboard with the account or with users. It is not a deployment route: to put a dashboard at a site, create it there.

## Site-level deployment

**Deployment scope and query scope are separate decisions.** Before deploying to a site, confirm the panels are scoped too: see the **Scope doctrine** section of `SKILL.md`. A site-deployed dashboard whose panels have no `site.id` predicate reports the wrong numbers, and one that filters on `site.name` drops `alert` and `asset` records without an error.

Create the dashboard in place at the site:

```text
sdl_create_dashboard {
  name:     "Site Overview",
  config:   <dashboard JSON as a string>,       # panels already filter site.id='<SITE_ID>'
  isPublic: true,
  scope:    "<ACCOUNT_ID>:<SITE_ID>"
}
-> the returned id is the udoId that sdl_list_files reports
```

An account-scoped API token can create at any site in its account this way.

### Two things that make a successful deploy look like a failure

**Set `isPublic: true` for anything a human will open.** `createDashboardV2` defaults `public` to
false and records `access.owner` as the calling identity. With an API service-account token that
owner is `serviceuser-<uuid>@mgmt-<n>.sentinelone.net`, not a person, so a private dashboard is
readable through the API and **invisible in the console to the operator**. It presents exactly like
a failed deploy. The same dashboard at the same scope became visible purely by
recreating it with `public: true`, and every pre-existing dashboard at that site was public.
Sharing a dashboard does not flip `public`; they are independent.

**Dashboard names reject punctuation, and the only error is `Invalid name`.** Tested one
character class at a time:

| Accepted | Rejected |
|---|---|
| letters, digits, space, `-`, `_`, `.`, `/` | `(` `)` `[` `]` `{` `}` `:` `,` `&` `'` `%` `#` |

So `My Dashboard (prod)` fails with no hint about which character was at fault. Normalise the name
before creating.

### Verify at BOTH scopes, not one

Confirming at a single scope proves nothing, because a listing at the wrong scope reports a live dashboard as absent.

```text
sdl_list_dashboards { scope: "<ACCOUNT_ID>:<SITE_ID>" }   -> must contain the dashboard id
sdl_list_dashboards { scope: "<ACCOUNT_ID>" }         -> expect it ABSENT from the account listing
```

On one console, `configFiles` returned 113 files at account scope and 4 at a site scope, same token and query. A dashboard created at site scope is invisible from account scope and `config_file` on its `udoId` reports it absent. **Every "not found" is scope-relative.**

### Getting the ids

```text
s1_api_get { path: "/web/api/v2.1/accounts" }                          -> data[].id
s1_api_get { path: "/web/api/v2.1/sites", params: { states: "active" } } -> data.sites[].{id, name}
   (the site id is the value used in site.id predicates and in the "<accountId>:<siteId>" scope)
```

## Deploying a dashboard via API

Deploy with the `sdl_*` MCP tools. Dashboard config files live at paths like `/dashboards/my-dashboard-name`.

### 1. Resolve the udoId, then write with a CAS guard

```text
1. sdl_list_files { pathPrefix: "/dashboards/" }
   -> filter for name == "/dashboards/soc-overview". Only /dashboards/ files carry a udoId,
      and a name can resolve to more than one file: if there is more than one match, stop
      and ask the user which udoId to keep.

2a. One match (update):
    sdl_get_file { udoId: <udoId> }                  -> content, version
    Write the current content to a backup file (your client's file-write tool) before changing anything.
    sdl_put_file { udoId: <udoId>, content: <new JSON>, expectedVersion: <version> }

2b. No match (first create only):
    sdl_put_file { path: "/dashboards/soc-overview", content: <new JSON> }
    -> record the returned udoId; every later deploy addresses by udoId
```

The `expectedVersion` argument is a CAS guard against concurrent writes from the SDL UI or another script.
Saving in the dashboard UI, including resizing or moving a panel, creates a new version. When a write
is refused (the refusal can arrive as a generic GraphQL error rather than a version conflict), read
the dashboard again, diff the live content against your last read, and ask whether someone is
editing it. Fold in their change or confirm it can be replaced, then write with the new version.
Never retry with the old version, and deploy while nobody has the dashboard open for editing.

### 2. Verify deployment by re-fetching (and check a canary)

```text
Wait ~3 s (eventual-consistency window), then:
sdl_get_file { udoId: <udoId> }
-> version must differ from the pre-write version
-> content must contain a canary string from the new section
```

A write that returns success does not guarantee the new content was written; always re-fetch and check for a canary string from the change.

### 3. Never update a dashboard by name, address it by udoId

The console's Configuration Files grid displays a dashboard as
`/dashboards/id/6554761743556608/AI Usage`. **That string is not a path.** The number is the
file's `udoId`; the real `name` is `/dashboards/AI Usage`. Writing to the display string returns
`no file exists at path`.

`addConfigFile(name:)` updates in place for `/lookups/`, `/datatables/`, `/logParsers/` and
`/automaticLookups`, but **creates a duplicate** for `/dashboards/`. Create a dashboard by name
once (it has no `udoId` yet), then address it by `udoId` for every update after that. One tenant
reached 152 copies of `/dashboards/AI Usage` and 256 surplus dashboard files this way.
`sdl_put_file` refuses a path-addressed write to an existing dashboard.

Resolve a name to its `udoId` with `sdl_list_files` (`pathPrefix: "/dashboards/"`). See
`sdl-api/references/config-file-graphql.md`.

**Resolving a name can return more than one file, and they need not share a storage form.**
On one tenant, 16 dashboard names had duplicates, and in 11 of those a single
name-addressed copy (`udoId: null`) sat alongside the `udoId`-addressed ones. Two consequences:

- Never assume a name resolves to exactly one file. Filter the listing, check the match count,
  and stop for a human decision when it is greater than one. Picking the first match
  edits an arbitrary copy.
- A name-addressed copy of a dashboard can exist. It is readable and writable by name, so a
  script that only ever addressed dashboards by name may appear to work correctly while
  operating on a file the console user never sees.

Duplicates on this tenant cluster almost entirely on stock template names (`AI Usage` had 152
copies, `EDR Data Collection Analysis` 25), while hand-authored names have none. Each install of
a template dashboard creates a new file, so a shared tenant accumulates copies over time
independently of anything the API does.

### 4. Layout coordinates accumulate

Panels are placed by `layout: {w, h, x, y}`. When appending a new section to an existing dashboard, compute the next `y` as `max(existing_y + existing_h)` across the tab, not by visual estimation. Off-by-a-few errors stack panels on top of each other and the UI will not flag this as an error.

### 5. Test panels in the SDL UI before declaring done

The SDL dashboard render engine has a longer query budget than the PowerQuery MCP. A query that times out in MCP validation may still render in the UI. Conversely, a query that returns from MCP may render slowly in the UI. The final smoke test for every dashboard is: open it in the UI, watch each tab load, confirm no panel spins indefinitely.

After deploying, open in the SDL UI: **Visibility Enhanced → Dashboards** → select the dashboard by name.

---

## Pre-deploy validation

### The browser renderer is a separate execution path

The SDL engine has three query surfaces: the V1 query API, the LRQ async API, and the in-browser dashboard renderer. The renderer has different timeouts, a stricter column-name parser, and a different concurrency model. A query that returns results instantly via the API can still hang the renderer. "All API queries pass" is necessary but not sufficient. The renderer is the only path that matters for dashboards, and it cannot be tested directly except by deploying and opening the page.

The learnings below let you predict and eliminate renderer failures before deploy.

### Parallel load test (run before every `sdl_put_file`)

The browser fires all panel queries in parallel on load. Total dashboard load time ≈ slowest single panel + small per-panel render overhead. Always run a parallel load test before deploying a new or significantly modified dashboard. Run `sdl_dashboard_validate` with the dashboard JSON as `config` (or a deployed dashboard's `udoId`) and the deployment `scope`. It runs the static dashboard checks, then replays every runnable panel query about 10 at a time with a 60 s limit per panel, and returns each panel's `status` (`ok`, `empty`, `slow` over 2 s, `error`, `skipped`), `verdict`, row count and elapsed time, plus `summary.slowestPanel`, `summary.wallClockMs` and `summary.acceptance`, which applies the thresholds below. Rewrite every panel that errors or comes back `slow`. Set `replay: false` for the static checks alone, with no tenant call.

Without the tool, issue one `powerquery_run` call per non-markdown panel (the panel's exact `query`, the dashboard's time range and `scope`, a small `maxRows`) as parallel tool calls in the same turn, about 10 at a time, and note any call that errors or is visibly slow to return. On the user's host, a Python harness can time each panel precisely: run the same queries through `SDLClient().power_query(...)` in a `ThreadPoolExecutor(max_workers=10)` and record per-panel elapsed time and the total wall clock.

**Acceptance thresholds:** slowest single panel ≤ 2s, wall-clock parallel ≤ 5s, zero failures. If the slowest panel exceeds 2s, identify it and rewrite: replace `group` with `top K`, narrow the initial filter, raise the timebucket granularity, or split the dashboard.

### Deploy-and-verify: sleep before re-fetching

`sdl_put_file` returns synchronously, but the file propagates across replicas with eventual consistency. Re-reading ~100ms after a successful write can report the file as absent. Always wait about 3 s before the verifying `sdl_get_file` by `udoId`, and confirm the returned `udoId` matches and the version bumped.

Without the wait, verification looks like a deploy failure even when the deploy succeeded.

---

## Escalation ladder when a deployed dashboard hangs

1. **Log out and log back in.** The SDL UI caches panel render state in the session. After a `put_file`, the browser can serve a stale render from the prior version even though the underlying config changed. A fresh login clears session state completely. Try this before any config investigation when the query is confirmed to return data.
2. **Hard refresh** (`Ctrl+Shift+R` / `Cmd+Shift+R`). Eliminates cached state from a previous version. Resolves ~10% of "still hung" reports.
3. **Check dev-tools network tab.** If panel queries are NOT being fired, the renderer is stuck before any HTTP call. Cause is structural (layout/options/JSON parse), not query performance. If queries ARE firing, record the slowest and move to step 3.
4. **Run the slow panel's query in isolation with `powerquery_run`.** If it returns fast, the issue is renderer-side (column names, `transpose`, panel options). If it is slow, optimise the query.
5. **Reduce panel count by 50%.** If the dashboard now loads, the issue was concurrency or memory in the renderer. Add panels back 25% at a time until a regression isolates the offender.
6. **Diff against a working reference dashboard in the same tenant.** `sdl_list_files` with `pathPrefix: "/dashboards/"`, `sdl_get_file` by `udoId` on a working dashboard, compare top-level keys, panel `layout` shape, `options` keys, and `graphStyle`-specific fields. Working dashboards in the same tenant are more reliable ground truth than any external documentation, because they reflect the rendering rules of the release the tenant runs.
7. **Roll back.** Always keep a backup of the prior dashboard JSON before writing a new version. Restore it with `sdl_put_file` by `udoId` and `expectedVersion: <current>` to unblock analysts while iterating offline.

---

## Pre-deploy checklist

Run this before every `sdl_put_file`. Items marked **[scripted]** are checked automatically by `sdl_dashboard_validate` (offline: `scripts/panel_safety_check.py`, which runs the same rules except timebucket sizing and table panel height). The save runs the same checks: a problem that stops a panel loading or rendering (P01 to P08, Q01, M01) refuses the save and names the tab, panel and fix; layout, limits, site scoping, table height and bucket sizing (L01, N01, N02, S01, S02, T01, B01) come back as warnings under `dashboardChecks`.

```text
PRE-AUTHORING
[ ] Live data-source enumeration confirms every dataSource.name used by the dashboard exists
[ ] powerquery_schema_discover run for every source; field list saved for the session
[ ] Discriminator field validated for every event.type the dashboard counts
[ ] No panel relies on a field that is only present in raw_data (or, if it does, the panel
    is a number/selective-table that won't time out under full-text)

JSON STRUCTURE (scripted)
[ ] Every panel has explicit x, y, w, h in layout                                  [scripted]
[ ] Every table panel has a layout h of at least 10                                [scripted]
[ ] When appending to existing dashboard, next y = max(existing_y + existing_h)
[ ] No panel uses `transpose <field> on timestamp` where <field> values may contain hyphens
[ ] No `graphStyle: "area"` panel with a `query:` field (must use `plots:`)        [scripted]
[ ] Markdown panels use `markdown:` field, not `content:`                          [scripted]
[ ] No content after `| transpose` (transpose must be terminal)                    [scripted]
[ ] No hyphenated arithmetic (`x-y` without spaces)                                [scripted]

QUERY HYGIENE (scripted)
[ ] All number panels end with `| limit 1`                                         [scripted]
[ ] All table panels end with explicit `| limit N`                                 [scripted]
[ ] All time-series panels use a timebucket appropriate for duration              [scripted]
[ ] min/max(timestamp) columns wrapped in simpledateformat(...) with tz
[ ] Any millisecond-typed time field multiplied by 1000000 before simpledateformat
[ ] Hostname/value-list filters use `field in (...)` not `field matches '(...)'`
[ ] Numeric fields wrapped with number() before arithmetic / sum / avg
[ ] No use of count_if / sum(if(predicate, value, 0)) / mid-pipeline | union (union-first is allowed) / named subqueries [scripted]
[ ] No `\\s` / `\\d` regex escapes inside `matches '...'`                          [scripted]
[ ] No full-text predicate combined with timebucket+transpose                      [scripted]
[ ] Number panels use only {format, precision, suffix} in options

NAMING & SEMANTICS
[ ] Every panel title reads as an SLA-grade claim (no overstated counts)
[ ] Distinct event populations under the same event.type live in separate sections
    each with a markdown header explaining the split
[ ] Panels that may legitimately return 0 have a markdown header explaining the
    SOC-positive interpretation
[ ] 3-5 sample events checked to verify which field carries the user semantic per event ID
[ ] Machine-account filter applied on user-facing panels

PERFORMANCE & LOAD
[ ] Parallel load test passes: wall-clock <= 5s, slowest panel <= 2s, zero failures (sdl_dashboard_validate summary.acceptance.pass)
[ ] All time-series panels obey the timebucket-vs-duration table

DEPLOYMENT
[ ] Backup of current dashboard JSON saved (for rollback)
[ ] sdl_put_file called with expectedVersion of the current deployed copy
[ ] ~3 s wait before re-fetching to verify deploy
[ ] Re-fetched content greps for a canary string from the change
[ ] Existing dashboard addressed by udoId from sdl_list_files, not by name (name-addressed writes are for the first create only)

POST-DEPLOY (MANDATORY)
[ ] Every panel replayed with sdl_dashboard_validate (or parallel powerquery_run calls, or scripts/validate_dashboard.py on the host); per-panel evidence JSON persisted
[ ] Markdown evidence file emitted alongside the JSON
[ ] scripts/render_validation_pdf.py run; PDF report delivered with the dashboard
[ ] PDF Appendix lists every empty-result panel with a SOC-meaningful interpretation
```

---
