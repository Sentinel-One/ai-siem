## secops-mcps image 1.7.0

Image **1.7.0** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.0. It adds a scope guard: on a token that reaches more than one account, a
query, alert listing or inventory call has to name the account or site it is for. Plugin
`s1-secops-skills` 1.4.12 applies the same rules in its Python scripts and tells Claude to ask
which account to use.

### MCP server

- **Scope guard.** The server reads what the token reaches (`GET /web/api/v2.1/user` and
  `GET /web/api/v2.1/accounts?countOnly=true`) and keeps the answer for five minutes. On a token
  that reaches one account nothing changes. On a token that reaches more than one account, a
  guarded tool with no scope is refused before any request: `scope_required` lists the reachable
  accounts when there are up to `S1_MAX_TENANT_ACCOUNTS` (default 100), and `tenant_wide_blocked`
  refuses above that.
- **Every account, on request.** The scope value `"all"` runs across every account up to
  `S1_MAX_TENANT_ACCOUNTS`. Above that only the operator setting `S1_ALLOW_TENANT_WIDE=true` allows
  it. No tool can set it.
- **Account lists.** `powerquery_run` and `powerquery_enumerate_sources` take a comma-separated
  account list in `scope`, sent as `tenant: false` with `accountIds`.
- **Default scope.** `S1_SCOPE` is the default for every guarded tool on a multi-account token,
  and `s1-secops-mcp setup` offers to store it. Guarded results report what ran in
  `scopeApplied.guard`.
- **Generic API tools.** An `s1_api_post` to `/sdl/v2/api/queries` follows the `powerquery_run`
  rule. Other `s1_api_get` and `s1_api_post` requests on a multi-account token carry a
  `scopeWarning` when they read agents, threats, alerts or a console GraphQL query without naming
  an account or site.
- **Read-only mode.** Saving a Graph Explorer query (`POST .../xdr/graph-explorer/query/management/query`)
  counts as a write. Graph explorer queries still run in read-only mode.
- **Launchers.** The Docker launchers pass `S1_MAX_TENANT_ACCOUNTS` and `S1_ALLOW_TENANT_WIDE` to
  the container when the client sets them.
- **Saved table filters.** The `s1_api_*` tools send `Authorization: Bearer` on
  `/web/api/v2.1/saved-filters/` paths (Inventory and alert table views), which refuse `ApiToken`.
- **Hyperautomation and Detection as Code.** `ha_get_workflow` returns an error when a workflow is
  not found, and `dac_export` states that rules already managed as code are not exported.

### Skills (plugin 1.4.12)

- **Python scripts:** `pq.py`, `lrq_sliced.py`, `inspect_source.py` and the SDL client take a
  scope, refuse an unscoped query on a multi-account token, read `S1_SCOPE` from the environment
  or the OS keychain, and report `scopeApplied`.
- **CLAUDE.md and every skill:** start with a token scope step. On a token that reaches more than
  one account, Claude asks which account or site to use and passes it on every call.
- **API reference:** the bundled specification adds the saved table filter and Hyperautomation
  connection routes, the scope field on saved endpoint filters and the Tag Manager type value, and
  points Inventory filters and asset tag rules to the routes the Operations Center uses (843
  operations).
- **Lifecycle tests:** reversible round trips for threat triage, blocklist, asset tags and dynamic
  tag rules, groups, saved filters, Hyperautomation connections and runs, platform detection rules
  and RemoteOps scripts, plus a live suite for the MCP tools. See [testing.md](../testing.md).

### Security

- **Base image unchanged:** the distroless Node 24 build already pinned is still the current one.
- **Scan result:** no critical, high or medium findings in Docker Scout, no critical or high
  findings in Trivy, and no finding of any severity has a fix available.

### Upgrade

Install the 1.7.0 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.0   # add --read-write if you use write access
```

Install plugin 1.4.12 again, then quit and reopen Claude Desktop. On a token that reaches more
than one account, set a default with `s1-secops-mcp setup` or name the account in your request.
Details, including Windows: [upgrading.md](../upgrading.md#169-to-170-plugin-1412) and
[scope.md](../scope.md).
