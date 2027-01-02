# Upgrading

Three things move independently: the **MCP image** (or npm install), the **skills plugin**, and
your **MCP client config**. Do them in that order.

`install` copies the launcher file you run and writes that launcher's default image, so an upgrade
starts from the new launcher (downloaded) or passes the image explicitly (`--image`, Windows
`-Image`). The current release is image `1.7.11`. If you are several releases behind, read the
sections in between for what changed, then follow [1.7.10 to 1.7.11](#1710-to-1711-plugin-1419).

- [1.7.10 to 1.7.11 (plugin 1.4.19)](#1710-to-1711-plugin-1419) (current release: image `1.7.11`, s1-secops-mcp `1.7.11`, plugin `1.4.19`)
- [1.7.9 to 1.7.10 (plugin 1.4.19)](#179-to-1710-plugin-1419)
- [1.7.8 to 1.7.9 (plugin 1.4.18)](#178-to-179-plugin-1418)
- [1.7.7 to 1.7.8 (plugin 1.4.17)](#177-to-178-plugin-1417)
- [1.7.6 to 1.7.7 (plugin 1.4.16)](#176-to-177-plugin-1416)
- [1.7.5 to 1.7.6 (plugin 1.4.15)](#175-to-176-plugin-1415)
- [1.7.4 to 1.7.5 (plugin 1.4.14)](#174-to-175-plugin-1414)
- [1.7.3 to 1.7.4 (plugin 1.4.14)](#173-to-174-plugin-1414)
- [1.7.2 to 1.7.3 (plugin 1.4.13)](#172-to-173-plugin-1413)
- [1.7.0 or 1.7.1 to 1.7.2 (plugin 1.4.13)](#170-or-171-to-172-plugin-1413)
- [1.6.9 to 1.7.0 (plugin 1.4.12)](#169-to-170-plugin-1412)
- [1.6.8 to 1.6.9 (plugin 1.4.12)](#168-to-169-plugin-1412)
- [1.6.7 to 1.6.8 (plugin 1.4.11)](#167-to-168-plugin-1411)
- [1.6.6 to 1.6.7 (plugin 1.4.11)](#166-to-167-plugin-1411)
- [1.6.5 to 1.6.6 (plugin 1.4.11)](#165-to-166-plugin-1411)
- [1.6.4 to 1.6.5 (plugin 1.4.10)](#164-to-165-plugin-1410)
- [Plugin 1.4.8 to 1.4.9](#plugin-148-to-149)
- [Plugin 1.4.7 to 1.4.8](#plugin-147-to-148)
- [Plugin 1.4.6 to 1.4.7](#plugin-146-to-147)
- [Plugin 1.4.5 to 1.4.6](#plugin-145-to-146)
- [1.6.3 to 1.6.4 (plugin 1.4.5)](#163-to-164-plugin-145)
- [Plugin 1.4.3 to 1.4.4](#plugin-143-to-144)
- [1.6.2 to 1.6.3 (plugin 1.4.3)](#162-to-163-plugin-143)
- [1.6.1 to 1.6.2 (plugin 1.4.2)](#161-to-162-plugin-142)
- [1.6.0 to 1.6.1 (plugin 1.4.2)](#160-to-161-plugin-142)
- [Plugin 1.4.0 to 1.4.1](#plugin-140-to-141)
- [1.5.7 to 1.6.0](#157-to-160)
- [Launcher update for Claude Code, Linux and WSL](#launcher-update-for-claude-code-linux-and-wsl)
- [1.5.6 to 1.5.7](#156-to-157)
- [Plugin 1.3.16 to 1.3.17](#plugin-1316-to-1317)
- [1.5.5 to 1.5.6](#155-to-156)
- [1.5.4 to 1.5.5](#154-to-155)
- [1.5.3 to 1.5.4](#153-to-154)
- [1.5.0, 1.5.1 or 1.5.2 to 1.5.3](#150-151-or-152-to-153)
- [1.4.x to 1.5.0](#14x-to-150)
- [Older: 1.2.x / 1.3.x to 1.4.x](#older-12x--13x-to-14x)
- [Remote edition](#remote-edition)
- [Moving from the earlier Copilot or AWS Quick packages](#moving-from-the-earlier-copilot-or-aws-quick-packages)
- [Rolling back](#rolling-back)

---

## 1.7.10 to 1.7.11 (plugin 1.4.19)

**What to do:**

1. **Point the launcher at the 1.7.11 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.11` (Windows `-Image`). Add `--copilot`, `--vscode`,
   `--quick`, `--codex` or `--grok` as before for those clients.
2. **Remote edition:** run `sentinelone/secops-mcps:1.7.11 serve`, or run the local installer's
   `--upgrade` (`-Upgrade`) or the cloud kit's `up` again.
3. **ChatGPT on the web:** open the server plugin's **Settings** and choose **Refresh tools**.
4. **Copilot Studio through a dev tunnel:** run `studio-tunnel.sh up` (Windows `studio-tunnel.ps1 up`) again.
   The URL stays the same.
5. **Plugin `1.4.19`:** the version number has not changed. Install it again from this release if you
   installed it before 2 January 2027 (Cowork → Customize → Browse plugins → upload → **Replace**).
6. **Quit and reopen** your MCP client.

**What you get:**

- **ChatGPT makes more calls before it reaches the rate limit.** It sends one message for each tool call.
- **A clear answer for people without access.** Someone who signs in but is in no allowed group is told to ask
  the administrator ([identity-providers.md](./identity-providers.md)).
- **All 434 hunts on the server**, for apps that run skill scripts there, and quick checks for one threat
  ([threat-hunter.md](./threat-hunter.md)).
- **A ChatGPT plugin file that uploads the first time**, and a separate one to publish to a workspace
  ([chatgpt.md](./chatgpt.md)).
- **Guides with screenshots** for ChatGPT and Grok, and steps for the Grok Build desktop app
  ([grok.md](./grok.md#grok-build-desktop-app)).

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.11 versions` shows `image_version` `1.7.11`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.11`. For the remote
edition, `GET /healthz` returns `200` and the server's startup line names version `1.7.11`.

---

## 1.7.9 to 1.7.10 (plugin 1.4.19)

**What to do:**

1. **Point the launcher at the 1.7.10 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.10` (Windows `-Image`). Add `--copilot`, `--vscode` or
   `--quick` as before for those clients, or `--codex` or `--grok` to add Codex or Grok Build.
2. **Remote edition:** run `sentinelone/secops-mcps:1.7.10 serve`, or run the local installer's
   `--upgrade` (`-Upgrade`) or the cloud kit's `up` again.
3. **Install plugin `1.4.19`** from this release (Cowork → Customize → Browse plugins →
   upload → **Replace**).
4. **Quit and reopen** your MCP client.

**What you get:**

- **ChatGPT, Codex and Grok.** Install and user guides, an installer option for Codex and Grok Build, and
  a package for ChatGPT ([chatgpt.md](./chatgpt.md), [grok.md](./grok.md)).
- **What triggered an alert.** `uam_get_alert` returns the alert's indicators, says whether one is
  marked as the trigger, and gives the filter that finds the event in Event Search
  ([mcp-tools.md](./mcp-tools.md)).
- **Logs from machines that already run the agent.** Ask for a log file to be collected and the
  skills create the collection rule, attach a parser and check that events arrive.
- **AI agent activity hunts.** Eight hunts for what AI agents do on your endpoints
  ([threat-hunter.md](./threat-hunter.md)).
- **First Seen rules.** The linter accepts a command line in the filter, refuses fields the rule cannot
  track, and warns when a group lists more than one field
  ([detection-rule-types.md](./detection-rule-types.md)).
- **Limits on automatic alert actions**, event collection filters and Application Control are covered
  in `mgmt-console-api`.

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.10 versions` shows `image_version` `1.7.10`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.10`. For the remote
edition, `GET /healthz` returns `200` and the server's startup line names version `1.7.10`.

---

## 1.7.8 to 1.7.9 (plugin 1.4.18)

**What to do:**

1. **Point the launcher at the 1.7.9 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.9` (Windows `-Image`). Add `--copilot`, `--vscode` or
   `--quick` as before for those clients.
2. **Remote edition:** run `sentinelone/secops-mcps:1.7.9 serve`, or run the local installer's
   `--upgrade` (`-Upgrade`) or the cloud kit's `up` again.
3. **Install plugin `1.4.18`** from this release (Cowork → Customize → Browse plugins →
   upload → **Replace**).
4. **Hyperautomation threat response template:** if you deployed it, import the new copy and fill in
   your connections again. The new copy looks up external destination addresses and acts on the result.
5. **Quit and reopen** your MCP client.

**What you get:**

- **Okta sign-in and read or write by group.** The remote edition validates Okta access tokens,
  and one group can read while another can write. Entra ID app roles do the same
  ([identity-providers.md](./identity-providers.md)).
- **Gemini.** Skill packages and guides for the Gemini web app and Gemini CLI
  ([gemini.md](./gemini.md)).
- **An audit trail that identifies people.** Records carry the Okta or Entra ID user id, including
  people refused at sign-in, and a ready-made dashboard shows them ([audit-trail.md](./audit-trail.md)).

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.9 versions` shows `image_version` `1.7.9`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.9`. For the remote
edition, `GET /healthz` returns `200` and the server's startup line names version `1.7.9`.

---

## 1.7.7 to 1.7.8 (plugin 1.4.17)

**What to do:**

1. **Point the launcher at the 1.7.8 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.8` (Windows `-Image`). Add `--copilot`, `--vscode` or
   `--quick` as before for those clients.
2. **Remote edition:** run `sentinelone/secops-mcps:1.7.8 serve`, or run the local installer's
   `--upgrade` (`-Upgrade`) or the cloud kit's `up` again.
3. **Entra ID with both scopes and roles set:** a user token now needs the roles as well as the
   scopes. Assign `MCP_ENTRA_REQUIRED_ROLES` to the users who should call before you upgrade, or
   remove the setting if you meant it for app-only callers and pin the client with
   `MCP_ENTRA_ALLOWED_CLIENT_IDS` instead.
4. **Install plugin `1.4.17`** from this release (Cowork → Customize → Browse plugins →
   upload → **Replace**).
5. **Quit and reopen** your MCP client.

**What you get:**

- **Cancelled calls clean up.** On the remote edition a client disconnect cancels its call, and a
  stop gives running calls `MCP_SHUTDOWN_GRACE_MS` (default 4000) to clean up, so `detection_prove`
  still deletes its temporary rule. Keep that value, plus `MCP_AUDIT_SHUTDOWN_MS` when the audit
  trail is on, below the platform's shutdown grace period.
- **Tighter remote edition.** Skill scripts read only the skill folders, `MCP_SCRIPT_PER_CALLER`
  (default 1) stops one caller holding every script slot, returned images and files that contain a
  configured secret are withheld, and the audit trail names write tools refused on a read-only
  server ([remote-configuration.md](./remote-configuration.md)).

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.8 versions` shows `image_version` `1.7.8`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.8`. For the remote
edition, `GET /healthz` returns `200` and the server's startup line names version `1.7.8`.

---

## 1.7.6 to 1.7.7 (plugin 1.4.16)

**What to do:**

1. **Point the launcher at the 1.7.7 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.7` (Windows `-Image`). Add `--copilot`, `--vscode` or
   `--quick` as before for those clients.
2. **Remote edition: switch to the one image and add `serve`.** There is no `1.7.7-http` tag. Run
   `sentinelone/secops-mcps:1.7.7` with the `serve` command, for example
   `docker run ... sentinelone/secops-mcps:1.7.7 serve`. Add `serve` to your own `docker run`,
   compose `command:` or orchestrator arguments. The local installers (`--upgrade` / `-Upgrade`)
   and the cloud kits (`up`) do this for you. Older `X.Y.Z-http` tags stay published.
3. **Remote edition with write on: name the writers.** With `S1_READ_ONLY=false`, the server
   refuses to start unless `MCP_WRITE_BEARER_TOKENS` (access keys) or `MCP_ENTRA_WRITE_ROLES`
   (Entra ID) names the callers that may write. If every accepted caller should write, set
   `MCP_ALLOW_ALL_CALLERS_WRITE=true`. The cloud kits and the local installers set it when write
   is on; `MCP_AUTH=none` (loopback only) does not need it.
4. **Install plugin `1.4.16`** from this release (Cowork → Customize → Browse plugins →
   upload → **Replace**).
5. **Quit and reopen** your MCP client.

`sdl_dashboard_check` is removed: use `sdl_dashboard_validate` with `replay: false`, which runs
the same checks with no tenant call.

**What you get:**

- **One image for both editions.** `sentinelone/secops-mcps:1.7.7` runs the stdio server by
  default and the Streamable HTTP server with `serve`, built from `mcp/docker/Dockerfile` on
  Chainguard Python with the Node 24 runtime. The image carries Python, so `skill_script_run`
  works on stdio too.
- **One tool list.** `s1_api_search_endpoints`, `s1_api_describe_endpoint`, `ha_find_action` and
  `skill_script_run` are listed by both editions. The first three answer from the bundled API
  reference and action library with no tenant call; `skill_script_run` runs one of 46 audited
  offline skill scripts in a sandbox. The stdio server lists 77 tools with no threat-intelligence
  keys, 79 with VirusTotal and 81 with both (one fewer without Python 3.10 or later, which
  `skill_script_run` needs; it is not offered on Windows). The remote edition lists the same tools
  except `s1_api_download`: a write key lists 76, 78 or 80, a read key 42, 44 or 46
  ([mcp-tools.md](./mcp-tools.md#what-the-remote-edition-changes)).
- **Write cannot open to every caller by accident.** The remote edition refuses to start with
  write on and no write keys or write roles, unless `MCP_ALLOW_ALL_CALLERS_WRITE=true`
  ([remote-security.md](./remote-security.md#write-access)).

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.7 versions` shows `image_version` `1.7.7`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.7`. For the remote
edition, the container runs `sentinelone/secops-mcps:1.7.7 serve` (or your rebuilt image with
`serve`), `GET /healthz` returns `200` and the server's startup line names version `1.7.7`.

---

## 1.7.5 to 1.7.6 (plugin 1.4.15)

**What to do:**

1. **Point the launcher at the 1.7.6 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.6` (Windows `-Image`). Add `--copilot`, `--vscode` or
   `--quick` as before for those clients. A remote edition moves to `1.7.6-http`.
2. **Install plugin `1.4.15`** from this release (Cowork → Customize → Browse plugins →
   upload → **Replace**).
3. **Quit and reopen** your MCP client.

The tool list is unchanged: 77 tools on the local (stdio) server.

**What you get:**

- **Parser checks catch an undefined pattern.** A field matcher such as `$timestamp=timestamp$`
  must name a predefined pattern or one defined under `patterns:`. The parser linter (rule R23, in
  `sdl_parser_lint`, the checks before an `sdl_put_file` save and the skill's `lint_parser.py`)
  reports any other name before the save, which the platform would refuse with
  `Unknown pattern "<name>"`.
- **AWS deploy kit.** `down` and `leftovers` skip a write-once audit bucket that S3 still lists
  for a short while after it was deleted.

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.6 versions` shows `image_version` `1.7.6`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.6`. For the remote
edition, `GET /healthz` returns `200` and the server's startup line names version `1.7.6`.

---

## 1.7.4 to 1.7.5 (plugin 1.4.14)

**What to do:**

1. **Point the launcher at the 1.7.5 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.5` (Windows `-Image`). Add `--copilot`, `--vscode` or
   `--quick` as before for those clients.
2. **Plugin:** stays at `1.4.14`; nothing to install.
3. **Quit and reopen** your MCP client.

The local (stdio) server has the same 77 tools and the same behaviour as 1.7.4.

**What you get:**

- **Remote edition.** The same tools over Streamable HTTP for clients that connect over the network,
  such as Microsoft Copilot Studio and VS Code: image `1.7.5-http`, bearer
  or Microsoft Entra ID sign-in, read-only by default, a write tier for named callers, and an audit
  trail to the Data Lake ([remote-server.md](./remote-server.md)).
- **Self-hosting.** Deploy kits for AWS, Azure and Google Cloud, local installers for macOS and
  Windows, and a reverse proxy guide ([self-hosting-cloud.md](./self-hosting-cloud.md),
  [remote-install.md](./remote-install.md),
  [self-hosting-reverse-proxy.md](./self-hosting-reverse-proxy.md)).
- **Client guides** for Copilot Studio, VS Code, GitHub Copilot and AWS Quick
  ([copilot.md](./copilot.md), [aws-quick.md](./aws-quick.md)).

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.5 versions` shows `image_version` `1.7.5`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.5`. For the remote
edition, `GET /healthz` returns `200` and the server's startup line names version `1.7.5`.

---

## 1.7.3 to 1.7.4 (plugin 1.4.14)

**What to do:**

1. **Point the launcher at the 1.7.4 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.4` (Windows `-Image`). To use the server from GitHub
   Copilot CLI, VS Code or AWS Quick instead, add `--copilot`, `--vscode` or `--quick`
   ([installation.md](./installation.md#microsoft-copilot-and-aws-quick)).
2. **Install plugin `1.4.14`** from this release (Cowork → Customize → Browse plugins →
   upload → **Replace**).
3. **Quit and reopen** your MCP client.

New options: `skipRuleChecks` on rule writes, `skipDashboardChecks` on dashboard saves, and
`summary` on `powerquery_run`. `--default-output-dir` on the launcher shares a folder for
`outputFile`.

**What you get:**

- **Checks before a save.** Detection rule bodies, dashboard panel queries and parsers are linted
  when you save them, and a save with an error is refused with the fix. Rule payloads with a wrong
  `queryLang`, or a scheduled rule with mitigation settings, are refused before the API sees them.
- **New tools:** `powerquery_lint`, `sdl_parser_lint`, `sdl_dashboard_validate` (replays every
  panel and reports a verdict per panel) and `detection_prove` (the detection-lab alert proof in
  one call, with guaranteed cleanup).
- **Other clients:** launcher targets and skill builds for GitHub Copilot and AWS Quick.

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.4 versions` shows `image_version` `1.7.4`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.4`.

---

## 1.7.2 to 1.7.3 (plugin 1.4.13)

**What to do:**

1. **Point the launcher at the 1.7.3 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.3` (Windows `-Image`).
2. **Install plugin `1.4.13`** from this release (Cowork → Customize → Browse plugins →
   upload → **Replace**). If you already have plugin 1.4.13, install it again: its skills are
   updated in this release.
3. **Quit and reopen** Claude Desktop.

No setting is new.

**What you get:**

- **LLMjacking and local model hunts** in `threat-hunter`: Bedrock models listed then invoked,
  invalid probe calls, model access enabled through the API, first-time invocation, invocation
  logging or guardrails deleted, Azure OpenAI and AI Services keys listed, a local model server
  started, and model weights written.
- **PowerQuery lint** refuses a quoted field name inside `any()` or `all()` and shows the form that
  runs, and no longer warns about escaped quotes, text inside a comment, or Windows variables such
  as `%TEMP%`.
- **Custom Detection exclusions:** a lookup by CIDR or wildcard goes after the first `| group`.
- **A new skill, `detection-lab`**, in the same plugin: builds one detection, proves it fires with
  a real alert, and takes in detections.ai rules and indicators. See
  [detection-lab.md](./detection-lab.md).

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.3 versions` shows `image_version` `1.7.3`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.3`.

---

## 1.7.0 or 1.7.1 to 1.7.2 (plugin 1.4.13)

**What to do:**

1. **Point the launcher at the 1.7.2 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.2` (Windows `-Image`).
2. **Install plugin `1.4.13`** from this release (Cowork → Customize → Browse plugins →
   upload → **Replace**). If you already have plugin 1.4.13, install it again: its skills are
   updated in this release.
3. **Quit and reopen** Claude Desktop.

No setting is new. `powerquery_run` refuses a PQ query with a known fault before sending it and
names the fix; pass `skipLint: true` to run a query exactly as written.

**What you get:**

- **PowerQuery lint before every query.** `powerquery_run` checks each PQ query and refuses one that
  would be rejected, or that would return rows that do not answer the question, with the rule and
  the fix. Warnings come back in `lint.findings`. The `powerquery` skill runs the same checks offline
  with `scripts/pq_lint.py`, for hunts, detection rule bodies and dashboard panels, and stays fast
  on very large queries.
- **SentinelOne MDR cases and their alerts are left to MDR.** On a console where MDR opens cases,
  the case tools mark them with `mdr: true` and refuse to change their status, severity, verdict,
  assignee or alerts unless the call passes `allowMdrCase: true`. `uam_set_status`,
  `uam_set_verdict` and `uam_assign_alert` do the same for an alert in an MDR case. A bulk
  `case_triage` that includes an MDR case changes nothing and names those cases in an `mdr_case`
  error, so filter on `mdr` first. An MDR case is still recognised after someone reassigns it (by
  its GLOBAL case level). MDR cases are GLOBAL: a token scoped to one account or site does not see
  them.
- **Writes are sent once.** A network error on a write is not re-sent unless the request never
  reached the server, so a rule, note or file the server already saved is not created twice.
- **Clearer time windows.** `uam_list_alerts` refuses `endTime` without `startTime` and a time it
  cannot read, so the alerts returned always match the window asked for.
- **CSV tables read like JSON tables.** `sdl_datatable_get_content` returns the same `columnNames`
  and `rows` document for a table uploaded as CSV, with `format` set to `json` or `csv`; an empty
  CSV table reads back as an empty table.
- **Skill guidance** for MDR cases, correlation and First Seen rules, Windows Remote Shell sessions,
  platform detection rules, Data Lake table content, and Hyperautomation loops and request bodies
  (see the [CHANGELOG](../../../mcp/s1-secops-mcp/CHANGELOG.md)).

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.2 versions` shows `image_version` `1.7.2`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.2`.

---

## 1.6.9 to 1.7.0 (plugin 1.4.12)

**A token that reaches more than one account needs a scope.** On such a token, a query, alert
listing, inventory, Data Lake configuration, Hyperautomation listing or Detection as Code export
with no scope is refused before it runs. Up to `S1_MAX_TENANT_ACCOUNTS` (default 100) the error
lists the accounts the token reaches. Account-level and site-level tokens work as before. See [scope.md](./scope.md).

**s1-secops-mcp 1.7.0 and the image:**

- `scope_required` (up to `S1_MAX_TENANT_ACCOUNTS`, default 100) and `tenant_wide_blocked` (above
  it) refuse a guarded call with no scope on a multi-account token.
- `"all"` asks for every account explicitly. Above the cap only the operator setting
  `S1_ALLOW_TENANT_WIDE=true` allows it.
- `powerquery_run` and `powerquery_enumerate_sources` take a comma-separated account list in `scope`.
- On a multi-account token `S1_SCOPE` is the default for every guarded tool (on a one-account
  token only the PowerQuery and Data Lake tools read it), and `setup` offers to store it.
- Requests carry `User-Agent: s1-secops-mcp/1.7.0`.
- The Docker launchers pass `S1_MAX_TENANT_ACCOUNTS` and `S1_ALLOW_TENANT_WIDE` to the container
  when they are set.

**Plugin 1.4.12 skills:** the Python runners (`pq.py`, `inspect_source.py`, `lrq_sliced.py`,
`SDLClient` queries) apply the same rules and take a scope (`--scope` on the command line,
`scope=` in `pq.run_pq` and `SDLClient`). They read `S1_SCOPE` from the environment or the OS
keychain.

**Upgrade:**

1. **If your token reaches more than one account**, decide on a default scope and store it:
   `s1-secops-mcp setup --name S1_SCOPE` (value `<accountId>` or `<accountId>:<siteId>`), or name
   the account or site in each request.
2. **Point the launcher at the 1.7.0 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.7.0` (Windows `-Image`).
3. **Install plugin `1.4.12`** again from this release (Cowork → Customize → Browse plugins →
   upload → **Replace**). Its skills ask which account or site to use on a multi-account token.
4. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.7.0 versions` shows `image_version` `1.7.0`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.7.0`.

---

## 1.6.8 to 1.6.9 (plugin 1.4.12)

**Case Management in full, Data Lake tables over REST, and API references from the S-26.4.2
specification.** 73 tools (69 without threat-intelligence keys). Credentials, profiles, output
folders, read-only mode and the CLAUDE.md override carry over.

**s1-secops-mcp 1.6.9 and the image:**

- New case tools: `case_files` (list, upload, download, update, delete), `case_watchers` and
  `case_assets`. `case_create` opens an empty case or an account-level case, and takes a severity
  type and grouping. `case_task` accepts IN_PROGRESS. Notes can be edited and deleted, and notes
  and messages can mention users. `case_post_message` edits, deletes, pins, reacts, reads threads
  and searches. `case_get` returns the case level, grouping, files and pinned messages, and
  `case_for_alert` takes up to 100 alerts.
- Eight `sdl_datatable_*` tools manage Data Lake tables through `/sdl/v2/api/datatables`.
- The `s1_api_*` tools accept `/sdl/v2/api/` paths and send them with `Authorization: Bearer`.
- `dac_export` takes the console's export filters.
- In read-only mode `case_files`, `case_watchers` and `case_post_message` run their read actions
  and refuse the rest; `case_assets` and the datatable writes are refused.
- Requests carry `User-Agent: s1-secops-mcp/1.6.9`.

**Skills (plugin 1.4.12):**

- **mgmt-console-api:** references rebuilt from the S-26.4.2 specification (834 operations), with
  `describe_endpoint.py` for one operation's parameters and body.
- **soc-investigator:** reads a case's pinned messages and files before the verdict, and puts a
  Case block in the report.
- **hyperautomation:** a workflow can trigger on a case being created (`event_type` `incident`).
- **threat-hunter:** CVE ranking can run through the SentinelOne hosted MCP server.
- The skills' Python clients send `User-Agent: s1-secops-skills/1.4.12`.

**Upgrade:**

1. **Point the launcher at the 1.6.9 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.6.9` (Windows `-Image`). The 1.6.8 launcher is enough.
2. **Install plugin `1.4.12`** (Cowork → Customize → Browse plugins → upload → **Replace**).
3. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.6.9 versions` shows `image_version` `1.6.9`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.6.9`.

---

## 1.6.7 to 1.6.8 (plugin 1.4.11)

**`powerquery_run` rides out backend throttling and expired queries, and the Threat Hunter groups
cloud audit hunts by principal.** No tools added or removed; credentials, profiles, output folders,
read-only mode and the CLAUDE.md override carry over.

**s1-secops-mcp 1.6.8 and the image:**

- `powerquery_run` retries a launch that fails with HTTP 500 naming backend throttling
  (`RequestLimitExceededException`), with backoff. A plain HTTP 500, which SDL also returns for
  some invalid queries, still fails at once.
- A launch HTTP 403 with an empty body is retried once. A 403 with an error body (a permission
  refusal) still fails at once.
- A poll 404 for an expired query ("Requested token=... not found") relaunches the query up to four
  times with backoff, instead of once.
- Requests carry `User-Agent: s1-secops-mcp/1.6.8`.

**Skills (plugin 1.4.11):**

- **Threat Hunter:** the field registry counts the values of each user, host and IP field. A field
  that holds one value, or far fewer values than another field of the same role (a parser writing
  one generic value for every assumed-role session), is no longer chosen as a hunt's grouping key.
  The user role can then fall back to `actor.user.uid` or `unmapped.userIdentity.arn`. Rebuild
  the hunt registry once after upgrading.

**Upgrade:**

1. **Point the launcher at the 1.6.8 image**, with your usual options: `~/.local/bin/s1-secops-mcp-launch.sh
   install --image sentinelone/secops-mcps:1.6.8` (Windows `-Image`). The 1.6.7 launcher is enough;
   no launcher change in this release.
2. **Install plugin `1.4.11`** again if you installed it before this release (Cowork → Customize →
   Browse plugins → upload → **Replace**).
3. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.6.8 versions` shows `image_version` `1.6.8`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.6.8`.

---

## 1.6.6 to 1.6.7 (plugin 1.4.11)

**A new Threat Hunter skill, and `s1_api_post` can write large responses to a file.** No tools
added or removed; credentials, profiles, output folders, read-only mode and the CLAUDE.md override
carry over.

**s1-secops-mcp 1.6.7 and the image:**

- `s1_api_post` accepts `outputFile` (and `overwrite`): the response goes to disk and the tool
  returns a summary with the total count, paging cursor, byte count and SHA-256. Under the Docker
  launcher the path must be inside the folder set with `install --output-dir`.
- Requests carry `User-Agent: s1-secops-mcp/1.6.7`.
- The base image is unchanged (Node v24.24.0, glibc 2.41-12+deb13u6).

**Skills (plugin 1.4.11):**

- **Threat Hunter (new):** alert-free hunting across every connected source and ATT&CK tactic,
  threat-led hunting from the tenant's vulnerability findings, scheduled runs with baselines and
  suppressions, and a report through the incident post-mortem engine. See
  [docs/skills.md](skills.md#threat-hunter).
- **Mgmt Console API:** a reference for the vulnerability and misconfiguration findings GraphQL.
- **SDL Solutions:** the incident post-mortem report gains report type `hunt`.

**Upgrade:**

1. **Install the 1.6.7 launcher**, with your usual options (`--read-write`, `--output-dir`; Claude
   Code users add `--claude-code`). macOS or Linux:

   ```bash
   mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
   ```

   Windows (PowerShell, options as `-ReadWrite`, `-OutputDir`):

   ```powershell
   $f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
   ```

   Already on the 1.6.6 launcher? `... install --image sentinelone/secops-mcps:1.6.7` (Windows
   `-Image`) with your current launcher is enough. Coming from 1.6.5 or earlier on macOS or Linux,
   download the launcher: the 1.6.6 exit-with-container change is in the launcher itself.
2. **Install plugin `1.4.11`** (Cowork → Customize → Browse plugins → upload → **Replace**).
3. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.6.7 versions` shows `image_version` `1.6.7`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.6.7`.

---

## 1.6.5 to 1.6.6 (plugin 1.4.11)

**A new incident post-mortem report solution, a named User-Agent on every request, and a launcher
that exits with its container.** No new tools; credentials, profiles, output folders, read-only mode
and the CLAUDE.md override carry over.

**s1-secops-mcp 1.6.6 and the image:**

- Every request the server sends (console, SDL, HEC, VirusTotal, Shodan) carries
  `User-Agent: s1-secops-mcp/1.6.6`, and Purple AI requests carry the same string. Filter on it in
  proxy and audit logs. If a proxy allowlists by User-Agent, add this one.
- The macOS and Linux launcher exits as soon as the container exits, including when Docker
  restarts. Claude then shows the server as disconnected and can reconnect it, instead of keeping a
  server that fails every tool call.
- The base image moves to the current distroless Node 24 build (Node v24.24.0, glibc
  2.41-12+deb13u6).

**Skills (plugin 1.4.11):**

- **SDL Solutions, incident post-mortem report (solution 16):** a customer-owned, offline HTML
  report (plus Markdown) built read-only from the console and the Data Lake, in three shapes:
  intrusion, single alert and non-endpoint. See
  [docs/solutions/incident-postmortem.md](solutions/incident-postmortem.md).
- **Remote Shell:** who can open a session and who turned the setting on, the four session
  activities, downloading the session transcript, and how a session looks in EDR telemetry
  (Mgmt Console API); checks before reading an alert on a Remote Shell session as hands-on-keyboard
  activity (SOC Investigator); no exclusion for alerts on the session itself (alert noise
  reduction).
- **SOC Investigator:** the investigation-mode queries use verified EDR field names and run with
  `edrStrict`.
- The skills' Python clients send `User-Agent: s1-secops-skills/1.4.11`.

**Upgrade:**

1. **Install the 1.6.6 launcher**, with your usual options (`--read-write`, `--output-dir`; Claude
   Code users add `--claude-code`). macOS or Linux:

   ```bash
   mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
   ```

   Windows (PowerShell, options as `-ReadWrite`, `-OutputDir`):

   ```powershell
   $f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
   ```

   On macOS and Linux, download the launcher rather than passing `--image`: the exit-with-container
   change is in the launcher itself. On Windows, `... s1-secops-mcp-launch.ps1 install -Image
   sentinelone/secops-mcps:1.6.6` with your current launcher is enough.
2. **Install plugin `1.4.11`** (Cowork → Customize → Browse plugins → upload → **Replace**).
3. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.6.6 versions` shows `image_version` `1.6.6`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.6.6`.

---

## 1.6.4 to 1.6.5 (plugin 1.4.10)

**PowerQuery runner diagnostics and export controls, and skill updates.** No new tools; credentials,
profiles, output folders, read-only mode and the CLAUDE.md override carry over.

**`powerquery_run` and the discovery tools (s1-secops-mcp 1.6.5):**

- Every result reports `elapsedMs`, and the completeness flags SDL returns
  (`partialResultsDueToTimeLimit`, `omittedEvents`, `discardedArrayItems`, `warnings`) are passed
  through, per slice and rolled up on sliced results.
- `previewRows` (0 to 50) sets the preview size on `outputFile` receipts. `logRowFormat: "event"`
  returns LOG rows as `{timestamp, severity, values}` with the session fields merged in.
- `powerquery_enumerate_sources` and `powerquery_schema_discover` take `startTime` and `endTime`
  for fixed historical windows.
- A query that opens with a typed join (`| left join`, `| inner join`, `| outer join`) runs as
  written.
- Short queries return without an extra poll. Failures say more: the empty body, `Retry-After`, a
  syntax hint on HTTP 500, a scope hint on HTTP 403, and the failed slice's index and window, with
  its sibling slices cancelled.
- A sliced `| savelookup` is refused, and `outputFile` always writes the whole result.

**Skills (plugin 1.4.10):**

- **PowerQuery:** a shorter `SKILL.md` with a query cost decision table, one slicing decision
  matrix, an A/B benchmark protocol, cheaper example queries, and a three-tier PowerQuery linter
  for evals.
- **Detection rules:** every backslash in real-time rule text is doubled; native MITRE is a
  per-scope capability; the scheduled interval divides 1440, with a lookback cap per interval.
- **SDL Solutions:** detection testing proves an alert for every rule type (single event,
  correlation, First Seen and scheduled) and cleans up until no test rule remains.
- **SDL Dashboard:** Summary Service rules: a timebucket is optional, tables come from an explicit
  `group`, and conditional counts replace a `| union`.
- **Correlation rules:** custom grouping across data sources (each source's field in one entity
  group); match in any order across sources, because an ordered rule misses a first stage that
  arrives after the second.
- **Mgmt Console API:** raising an alert from a hunt finding (Event Search Mark as alert / suspicious
  / threat, and `dv-mark-as-threat`); Detection Library created and updated times, sorting and
  paging.
- **SOC Investigator and alert noise reduction:** alerts raised by hand from Event Search are
  recognised; the verdict a suspicious mark arrives with is not a Benign review.

**Upgrade:**

1. **Install the 1.6.5 launcher**, with your usual options (`--read-write`, `--output-dir`; Claude
   Code users add `--claude-code`). macOS or Linux:

   ```bash
   mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
   ```

   Windows (PowerShell, options as `-ReadWrite`, `-OutputDir`):

   ```powershell
   $f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
   ```

   To keep the launcher you have, pass the image instead:
   `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.5` (Windows:
   `... s1-secops-mcp-launch.ps1 install -Image sentinelone/secops-mcps:1.6.5`).
2. **Install plugin `1.4.10`** (Cowork → Customize → Browse plugins → upload → **Replace**).
3. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.6.5 versions` shows `image_version` `1.6.5`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.6.5`.

---

## Plugin 1.4.8 to 1.4.9

Skills only: the image and `s1-secops-mcp` stay at `1.6.4`, so there is nothing to reinstall.
Download the new `.plugin` and replace the old one (Cowork → Customize → Browse plugins → upload →
**Replace**). What changed:

- **First Seen rules:** create, list, test and export native First Seen detections
  (`queryType: "uebafirstseen"`), and choose between them and the UEBA solution's NEW-BEHAVIOR.
  Guide: [detection-rule-types.md](detection-rule-types.md).
- **Alert Export API:** bulk and incremental export of UAM alerts to another system.
- **Lateral Movement alerts:** where the source asset and the exclusion hash appear.
- **Threat Intelligence Indicator events:** query and join IOC matches back to the original event.
- **LLM actions in Hyperautomation:** the native LLM step's tiers, response formats, output,
  credits and limits, a guide to the LLM Cookbook templates, and workflows that are built,
  run and checked against the outcome you asked for before they are handed over.
- **Smaller additions:** AI investigation eligibility, the Detection Library API, event collection
  filters, exclusion hit counts, MDR workflows, Data Pipelines ingest paths, Cloud Funnel's EDR
  Slim Schema, and alert severity on Windows Agent 26.3.

---

## Plugin 1.4.7 to 1.4.8

Skills only: the image and `s1-secops-mcp` stay at `1.6.4`, so there is nothing to reinstall.
Download the new `.plugin` and replace the old one (Cowork → Customize → Browse plugins → upload →
**Replace**). What changed:

- **PQC readiness (new SDL solution):** where quantum-vulnerable cryptography sits and how far
  migration has gone, from native EDR runtime signals and the built-in Crypto Inventory RemoteOps
  scripts. Guide: [solutions/pqc-readiness.md](solutions/pqc-readiness.md).
- **RemoteOps results to SDL (new SDL solution):** run a Data Collection script on chosen endpoints
  and query its results in the Data Lake with no parser. Guide:
  [solutions/remoteops-to-sdl.md](solutions/remoteops-to-sdl.md).
- **PowerQuery:** shortcut fields belong in the initial filter; predicate cost; RemoteOps result
  fields; cryptography hunts.
- **Dashboards:** Summary Service eligibility and two-stage aggregates.
- **Hyperautomation:** a building block for RemoteOps scripts that deliver to the Data Lake.

---

## Plugin 1.4.6 to 1.4.7

Skills only: the image and `s1-secops-mcp` stay at `1.6.4`, so there is nothing to reinstall.
Download the new `.plugin` and replace the old one (Cowork → Customize → Browse plugins → upload →
**Replace**). What changed:

- **Hyperautomation action library:** the skill ships all 3,690 packaged actions across 226
  integrations and searches them locally (`scripts/find_action.py`), so every packaged action in a
  generated workflow carries a current `public_action_id`, with the pack's `url` and `payload`
  templates.
- **Marketplace templates:** the 156 ready-made workflows are indexed, and the skill points to a
  matching template before building a workflow from scratch.
- **Dashboard linter:** `panel_safety_check.py` reads a `|` or a character range inside a quoted
  regex as part of the string, not as a pipe or as hyphenated arithmetic.

---

## Plugin 1.4.5 to 1.4.6

Skills only: the image and `s1-secops-mcp` stay at `1.6.4`, so there is nothing to reinstall.
Download the new `.plugin` and replace the old one (Cowork → Customize → Browse plugins → upload →
**Replace**). What changed:

- **Detection testing (new SDL solution):** prove a detection before it goes live. Platform
  coverage first, real-data validation with field coverage, query proof with tagged synthetic
  events, alert proof with a temporary rule, real-telemetry proof with harmless lookalikes on
  Windows and Linux test endpoints, native versus custom, A/B against the current rule, and
  evidence labelled simulated, real telemetry or real data. Guide:
  [solutions/detection-testing.md](solutions/detection-testing.md).
- **PowerQuery EDR fields:** DNS uses `event.dns.request` and `event.category = 'dns'`; registry
  persistence reads `Registry Value Create` and `Registry Value Modified`; `registry.keyPath` uses
  `MACHINE\` and `USER\<SID>\` roots; the `event.type` and `event.category` lists are complete.
  The DNS, Run-key and UAC-bypass examples follow these rules.
- **PowerQuery operators:** `matches` searches anywhere in the value, `!` before a bare `let`
  variable is not a negation, `=` and `in` are case-sensitive on enum-like fields, and
  `net_ipsubnet` is the CIDR function. A new Sigma and KQL conversion reference.
- **Custom detection rules:** enable every rule after creating it, and when test events count for
  each rule type; one table for scheduled-rule restrictions (the part before the first `| group`);
  lookup limits (100,000 rows and 1.5 MB documented per `savelookup` table, 144.6 MB
  measured) and 10,000 rows before the first `group`; `queryLang: "2.0"`
  on events rules that use 2.0 operators.
- **Hunts and investigations:** value-anywhere IOC searches leave out SentinelOne's own `alert`,
  `indicator` and `ActivityFeed` records, which are not independent corroboration; TTP sweeps
  report events with no `agent.uuid` as test data.
- **Solutions:** onboarding field checks for common third-party sources, an OCSF mapping checklist
  for the fields detections read, a regression check before deploying a suppression, the Risk-Based
  Alerting exclusion written `!( ... in:anycase (...))`, and evidence reporting in every solution summary.
- **RemoteOps:** the script recipe matches the API (upload, `guardrails/check` with `agentIds`,
  `execute` with a top-level `filter`, status by `parentTaskId`, delete).
- **CLAUDE.md:** the cross-source IOC template leaves out SentinelOne's own records. The image
  carries the 1.6.4 copy of `CLAUDE.md` until its next release; the plugin carries the new text.

---

## 1.6.3 to 1.6.4 (plugin 1.4.5)

**Case Management tools, and skills that work with cases.** Credentials, profiles, output folders,
read-only mode and the CLAUDE.md override carry over.

**New tools (15):**

- Reads: `case_list`, `case_get`, `case_for_alert`, `case_metadata`, `case_rules`. Allowed in
  read-only mode.
- Writes: `case_create`, `case_update`, `case_triage`, `case_add_note`, `case_task`, `case_iocs`,
  `case_post_message`, `case_alerts`, `case_rule_apply`, `case_rules_scope`. Refused in read-only
  mode. Each write re-reads what it changed and reports `verified`.
- `case_update` reads the case first and sends every field, so a field you leave out keeps its
  value. `case_rules_scope` needs `confirm: true`.
- Case and alert state are independent: no case tool changes an alert unless `case_triage` gets
  `alsoAlerts: true`.

**Skills (plugin 1.4.5):**

- **Mgmt Console API:** a Case Management reference (`references/CASE_MANAGEMENT.md`): the tools,
  the behaviour to know before acting, request shapes, filters, variable types, and creation rules.
  `UNIFIED_ALERTS.md` adds the `S1/incident/create` and `S1/incident/addToExisting` payloads.
- **SOC Investigator:** triage checks `case_for_alert`, investigates the case as one incident, and
  offers to write the findings back to the case (note, IOCs, tasks, message, verdict) on your yes.
- **Hyperautomation:** case write-backs from a workflow (find the alert's case, open one, add a
  note, post a message, link an IOC, close it), passing values as typed variables. Also:
  - a compared value that looks like a number or boolean never matches a string input, so Claude
    emits `yes`/`no` from `Function.JQ` instead; numeric inputs such as `status_code` still compare
    against `"200"`. Non-empty tests use a sentinel, because the console UI rejects an empty
    compared value and `exists`;
  - no scalar variable with an empty value, and no `<<...>>` around a body variable;
  - workflows move agents with `PUT /groups/{id}/move-agents` (HTTP 200 with `data.agentsMoved`)
    and `POST /agents/actions/move-to-site`.
- **SDL Solutions:** Case Management onboarding: inheritance check, six starter creation rules
  (critical, ransomware, credential access, lateral movement, command and control, exfiltration or
  impact) with grouping and default tasks, and an end-to-end test with a test alert.
- **CLAUDE.md:** triage reads the alert's case before the verdict.

**Upgrade:**

1. **Install the 1.6.4 launcher**, with your usual options (`--read-write`, `--output-dir`; Claude
   Code users add `--claude-code`). macOS or Linux:

   ```bash
   mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
   ```

   Windows (PowerShell, options as `-ReadWrite`, `-OutputDir`):

   ```powershell
   $f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
   ```

   To keep the launcher you have, pass the image instead:
   `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.4` (Windows:
   `... s1-secops-mcp-launch.ps1 install -Image sentinelone/secops-mcps:1.6.4`).
2. **Install plugin `1.4.5`** (Cowork → Customize → Browse plugins → upload → **Replace**).
3. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.6.4 versions` shows `image_version` `1.6.4`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.6.4`.

---

## Plugin 1.4.3 to 1.4.4

Skills only: the image and `s1-secops-mcp` stay at `1.6.3`, so there is nothing to reinstall.
Download the new `.plugin` and replace the old one (Cowork → Customize → Browse plugins → upload →
**Replace**). What changed:

- **Unprotected endpoints dashboard 1.0.1:**
  - a new Missing EPP by subnet panel, with active devices, missing EPP, deploy candidates and the
    percentage missing for each account, site and subnet;
  - the device list shows each device's own IP and subnet, with the site's public IP in its own
    column, and returns every unprotected device, up to 10,000;
  - sites are shown with their account, so sites that share a name stay separate.

  Redeploy the dashboard from the template, or import version 1.0.1 from the Dashboard Library.
- **Unprotected endpoints report:** device lists use the device's own IP and add public IP and
  account; the subnet breakdown adds deploy-ready and the percentage missing.

---

## 1.6.2 to 1.6.3 (plugin 1.4.3)

**Alerts carry their scope and history, and the unprotected endpoints report checks for false
positives.**
Credentials, profiles, output folders, read-only mode and the CLAUDE.md override carry over.

**Changed:**

- `uam_get_alert` and `uam_list_alerts` return the alert's `accountId`, `accountName`, `siteId` and
  `siteName` as flat fields. `uam_get_alert` adds `detectionScope` when the alert was detected under
  a different account or site.
- `uam_get_alert` returns the alert's history: `history` (`createdAt`, `eventType`, `eventText`),
  `historyTotalCount`, and `historyTruncated` when there are more than 500 entries.

**Skills (plugin 1.4.3):**

- **Unprotected endpoints report:**
  - It checks every Network Discovery device with Missing EPP against every agent: live and
    decommissioned, in every site.
  - Matching is by MAC, by IP on the same gateway, and by hostname. The report shows likely false
    positives and review items in their own section, with the console count next to the count after
    the check.
  - It adds AD, Entra and cloud gap lists, a Network Discovery settings check, and the options that
    close what no source can see.
  - The matcher is `sdl-solutions/scripts/nd_agent_crosscheck.py`.
- **Dashboard template:** two new panels run the check in PowerQuery
  (`sdl-solutions/assets/nd_agent_crosscheck.pq`), and a third shows Missing EPP devices by identity
  strength.
- **Alert triage:** follow-up queries and actions on an alert use the alert's account and site as
  their scope.

**Upgrade:**

1. **Install the 1.6.3 launcher**, with your usual options (`--read-write`, `--output-dir`; Claude
   Code users add `--claude-code`). macOS or Linux:

   ```bash
   mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
   ```

   Windows (PowerShell, options as `-ReadWrite`, `-OutputDir`):

   ```powershell
   $f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
   ```

   To keep the launcher you have, pass the image instead:
   `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.3` (Windows:
   `... s1-secops-mcp-launch.ps1 install -Image sentinelone/secops-mcps:1.6.3`).
2. **Install plugin `1.4.3`** (Cowork → Customize → Browse plugins → upload → **Replace**).
3. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.6.3 versions` shows `image_version` `1.6.3`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.6.3`.

---

## 1.6.1 to 1.6.2 (plugin 1.4.2)

**`dac_apply` is tied to the reviewed bundle.** Credentials, profiles, output folders, read-only
mode and the CLAUDE.md override carry over.

**Changed:**

- `dac_apply` requires `expectedZipSha256`: pass `bundle.zipSha256` from the `dac_diff` you
  reviewed, together with `expectedSummary`. It rebuilds the bundle from the same input and refuses
  before sending anything when the hash differs, so a changed rule file is refused even when the
  change counts are the same. A call without it is refused with a message naming the field.
- When `dac_apply` times out, fails on the network or gets an HTTP 5xx, the error says the apply may
  have been committed and to run `dac_diff` before trying again. HTTP 429 is retried.
- `deploymentsFile` must be a `.yaml` or `.yml` file.
- `asset_inventory_search` and `asset_inventory_filter_values`: `match` works on text fields such
  as `name`; list fields such as `missingCoverage`, `activeCoverage`, `surfaces` and
  `discoveryMethods` take `stringIn`.

**Skills (plugin 1.4.2 bundle):** the Detection as Code playbook passes `expectedZipSha256` to
`dac_apply`; the PowerQuery skill shows where to add `tag != 'logVolume'` inside a subquery; the
Asset Inventory reference gives the `match` shape (`{values: [..]}`) and the fields that refuse it.

**Upgrade:**

1. **Install the 1.6.2 launcher**, with your usual options (`--read-write`, `--output-dir`; Claude
   Code users add `--claude-code`). macOS or Linux:

   ```bash
   mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
   ```

   Windows (PowerShell, options as `-ReadWrite`, `-OutputDir`):

   ```powershell
   $f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
   ```

   To keep the launcher you have, pass the image instead:
   `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.2` (Windows:
   `... s1-secops-mcp-launch.ps1 install -Image sentinelone/secops-mcps:1.6.2`).
2. **Reinstall plugin `1.4.2` from the current bundle** (Cowork → Customize → Browse plugins → upload → **Replace**). It carries the skill changes above.
3. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.6.2 versions` shows `image_version` `1.6.2`,
and the MCP entry in your client config names `sentinelone/secops-mcps:1.6.2`.

---

## 1.6.0 to 1.6.1 (plugin 1.4.2)

**New tools, two fixes, no breaking changes.** Credentials, profiles, output folders, read-only
mode and the CLAUDE.md override carry over. If you are on 1.5.x, read
[1.5.7 to 1.6.0](#157-to-160) first: it renames tools and removes the bundled servers.

| New tool | What it does | Read-only mode |
|---|---|---|
| `dac_export` | Exports your custom detection rules as Detection as Code YAML (ZIP or extracted folder), ready to commit | Runs (writes only to your machine) |
| `dac_diff` | Shows what a rules bundle would create, update, delete, import or retain on the console. Changes nothing | Runs |
| `dac_apply` | Applies a bundle, only when a fresh diff matches the summary you reviewed. Changes the tenant and is marked destructive | Refused until write is enabled |
| `asset_inventory_counts` | Asset Inventory totals per category and surface | Runs |
| `asset_inventory_search` | Filtered, sorted, paged asset lists on any surface; `countOnly` for an exact count | Runs |
| `asset_inventory_get` | One asset's criticality, tags, coverage and alert counts, by asset id or agent UUID | Runs |
| `asset_inventory_filter_values` | The values that exist for a field, with counts, for exact filter labels | Runs |

The client now lists 47 tools with both threat-intel keys stored, 43 with none.

**Fixed:**

- `powerquery_run`: a subquery in the initial filter works with the default metering exclusion and
  with a site `scope` (it no longer fails with HTTP 400 `Expected ")"`). You no longer need to write
  `tag != 'logVolume'` yourself or pass `includeMetering: true`.
- `s1_api_get` adds `isLegacy=false` only to `/cloud-detection/rules` and
  `/cloud-detection/rules/<id>`; other sub-paths such as `/rules/export-vcs` are sent as written.

**Skills (plugin 1.4.2):**

- **Detection as Code** uses the console's native engine: YAML rules plus a manifest per console,
  a console-computed diff on each pull request, apply on merge through the official SentinelOne
  `detection-as-code` reference workflow. The TOML starter (`detection-as-code-starter/`,
  `dac_lint.py`, `dac_sync.py`) is removed; to move a repository built from it, export the console
  rules with `dac_export` and follow `sdl-solutions/references/detection-as-code.md`.
- **Unprotected endpoints report:** a new read-only solution ("find our unprotected endpoints").
- Asset Inventory GraphQL reference, custom correlation entity rules, verify-and-repeat rule
  deletion, the `| filter` rule for `| datasource assets` dashboards, and asset context in
  soc-investigator triage.

**Upgrade:**

1. **Re-run `install` with the 1.6.1 image** and your usual options (add `--read-write` again if
   you use write access). macOS or Linux:
   `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.1`. Windows:
   `powershell -NoProfile -ExecutionPolicy Bypass -File $HOME\bin\s1-secops-mcp-launch.ps1 install -Image sentinelone/secops-mcps:1.6.1`.
   Claude Code users: add `--claude-code`.
2. **Install plugin `1.4.2`** (Cowork → Customize → Browse plugins → upload → **Replace**).
3. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Check:** `docker run --rm sentinelone/secops-mcps:1.6.1 versions` shows `image_version` `1.6.1`,
and the server log's `Tools:` line shows 43 to 47 listed depending on the threat-intel keys you
stored.

---

## Plugin 1.4.0 to 1.4.1

Skills only: the image and `s1-secops-mcp` stay at `1.6.0`, so there is nothing to reinstall.
Download the new `.plugin` and replace the old one (Cowork → Customize → Browse plugins → upload →
**Replace**). What changed:

- **powerquery:** corrections from about 500 live queries. Lazy quantifiers, lookaheads and named
  groups work; `* contains` also works after a pipe (slower); `first()` / `last()` need an earlier
  `sort`; `| columns *` is rejected, so use `queryType: "LOG"` to see every field. More functions
  are listed as banned, with what to write instead.
- **Subqueries and the metering filter:** fixed in s1-secops-mcp 1.6.1 (see
  [1.6.0 to 1.6.1](#160-to-161-plugin-142)). On 1.6.0, write `tag != 'logVolume'` in the initial
  filter yourself or pass `includeMetering: true`. The skill's Python client
  (`mgmt-console-api/scripts/pq.py`) handles subqueries.
- **hyperautomation:**
  - `data_formation` never reached GA and is no longer generated; use a Variable action.
  - Activity triggers must be automatic: an on-demand activity trigger imports but never runs.
  - The new **Switch** action (release 26.3.6) is documented, with the fields to take from a
    console export until its full JSON is confirmed.

---

## 1.5.7 to 1.6.0

**The image now runs one MCP server, `s1-secops-mcp`.** The `purple-mcp`, `virustotal` and
`shodan` servers are no longer in the image. What they were used for is now built into
`s1-secops-mcp`, using your own keys:

| Built-in tool | What it does | Needs |
|---|---|---|
| `purple_ai_query` | Ask Purple AI a question in natural language. Returns a written answer, or a PowerQuery plus time range that Purple AI suggests but does not run (run it with `powerquery_run`). Each call is a new conversation; expect 5 to 15 s | The console token you already store; always listed |
| `ti_vt_lookup`, `ti_vt_relationship` | VirusTotal report for a hash, IP, domain or URL (defanged input accepted), and one relationship page (contacted domains, resolutions, related threat actors and so on) | `VIRUSTOTAL_API_KEY` |
| `ti_shodan_host`, `ti_shodan_dns` | Open ports, services, CVEs, owner and tags for an IP; resolve up to 25 hostnames or reverse up to 25 IPs. Neither spends query credits | `SHODAN_API_KEY` |

The image is also smaller and simpler: a distroless Node 24 base with no shell, no package manager
and no Python, running as an unprivileged user. Credentials, profiles, output folders, read-only
mode and the CLAUDE.md override carry over unchanged.

**Upgrade:**

1. **Re-run `install`** with your usual options (add `--read-write` again if you use write access).
   It installs the current launcher, writes the `s1-secops-mcp` entry with `1.6.0`, removes the old
   `purple-mcp`, `virustotal` and `shodan` entries that ran this launcher, and pulls the image.
   Servers you added yourself with other commands are kept. macOS or Linux:

   ```bash
   mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
   ```

   Windows (PowerShell):

   ```powershell
   $f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
   ```

   Claude Code users: add `--claude-code`. It registers `s1-secops-mcp` and removes the old
   entries only when they ran this launcher. `--with-shodan` (Windows: `-WithShodan`) is still
   accepted but does nothing.
2. **Optional: store threat-intel keys.** Your stored `VIRUSTOTAL_API_KEY` is reused as is. To add
   or change a key, run `~/.local/bin/s1-secops-mcp-launch.sh setup` (Windows:
   `powershell -NoProfile -ExecutionPolicy Bypass -File $HOME\bin\s1-secops-mcp-launch.ps1 setup`),
   which prompts for `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY`; press Enter to keep a value or skip
   it. The end of `install` shows which tools are on, for example
   `Built-in tools: Purple AI on, VirusTotal on, Shodan off (no SHODAN_API_KEY)`.
3. **Install plugin `1.4.1`** (1.4.0 or later; Cowork → Customize → Browse plugins → upload → **Replace**).
4. **Restart the client** (quit Claude Desktop completely and open it again, or restart Claude Code).

**Tool names that changed.** If you have saved prompts, scripts or runbooks that name tools from
the old servers, update them:

| Old tool (server) | Use now |
|---|---|
| `get_file_report`, `get_ip_report`, `get_domain_report`, `get_url_report` (VirusTotal MCP) | `ti_vt_lookup` |
| `get_file_relationship`, `get_ip_relationship`, `get_domain_relationship`, `get_url_relationship` (VirusTotal MCP) | `ti_vt_relationship` |
| `purple_ai` (purple-mcp) | `purple_ai_query` |
| `powerquery` (purple-mcp) | `powerquery_run` |
| `list_alerts`, `search_alerts` (purple-mcp) | `uam_list_alerts` |
| `get_alert` (purple-mcp) | `uam_get_alert` |
| `threat_intel_by_hash`, `threat_intel_by_ip`, `threat_intel_by_domain`, `threat_intel_by_url` (purple-mcp) | `ti_vt_lookup` |

The built-in VirusTotal tools cover reports and the common relationships. A free VirusTotal key
allows 4 lookups a minute and 500 a day, and some relationships (`related_threat_actors`,
`similar_files`) need a premium key. For VirusTotal features the built-in tools leave out (VT
Intelligence search, sandbox behaviour, collections), or to keep using purple-mcp's own tools, add
those servers from their official sources: [connect-optional-tools.md](./connect-optional-tools.md).

**Check:**

- The client lists `s1-secops-mcp` and no `purple-mcp`, `virustotal` or `shodan` entry from this
  launcher. An old entry left behind fails with `'<name>' was removed in 1.6.0 ... run install again`
  in its log; run `install` again.
- The server log (`~/Library/Logs/Claude/mcp-server-s1-secops-mcp.log` on macOS) shows
  `Threat intel: Purple AI on, VirusTotal on|off, Shodan on|off` and a `Tools:` line: 36 listed with
  no threat-intel keys, 38 with VirusTotal only, 40 with both.
- `docker run --rm sentinelone/secops-mcps:1.6.0 versions` shows `image_version` `1.6.0` and one
  server.

---

## Plugin 1.3.16 to 1.3.17

Skills only. The image and `s1-secops-mcp` stay at 1.5.6, and nothing in your config changes.
Install plugin `1.3.17` (Cowork → Customize → Browse plugins → upload → **Replace**).

What it adds:

- **hyperautomation:** an L1 triage template (`references/l1-triage-template.md`); `llm` actions
  take `json_schema` as a JSON string and their output is read at `.data`; branching on a strict
  output with a safe default; per-group `run_automatically`; account-scope workflow lists include
  every site's workflows, so filter before a delete-by-name; the export, patch, re-import and
  re-bind loop for editing a deployed flow; hash and scope extraction from the raw alert; if a
  console does not accept the `llm` action, contact your SentinelOne account team to enable it.
- **mgmt-console-api:** account and site licences (`references/licences.md`).
- **CLAUDE.md:** an Investigation Hygiene section.

---

## Launcher update for Claude Code, Linux and WSL

A launcher fix for Claude Code on Linux and WSL, released after 1.5.7. The current launcher includes it and installs image `1.6.1`, so following these steps today also performs the [1.5.7 to 1.6.0](#157-to-160) and [1.6.0 to 1.6.1](#160-to-161-plugin-142) upgrades. MCP clients run the installed copy in `~/.local/bin`, so a fresh download alone does not apply the fix: run `install` again.

1. Download the launcher and re-run `install` with your usual options (add `--read-write` again if you use write access):

   ```bash
   curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o /tmp/s1-secops-mcp-launch.sh && sh /tmp/s1-secops-mcp-launch.sh install
   ```

2. **Claude Code users** (macOS, Linux, WSL): add `--claude-code` so the server is registered with Claude Code. This also sets `MCP_TIMEOUT` to 120 s in `~/.claude/settings.json`, which applies to every MCP server in Claude Code. Then restart Claude Code.
3. **WSL users:** credentials are read from Windows Credential Manager when no Linux Secret Service is available, so values already stored by the Windows launcher or Cowork are reused. Turn on Docker Desktop's WSL integration for the distro and add your user to the `docker` group.

**Check:** `~/.local/bin/s1-secops-mcp-launch.sh status` lists your stored values, and `/mcp` in Claude Code shows `s1-secops-mcp` connected.

---

## 1.5.6 to 1.5.7

A dependency and base-image update. No configuration changes: credentials, profiles, output folders and the plugin (1.3.17) carry over.

1. Re-run `install` with the `1.5.7` image and the same options as before. `install` writes the mode you ask for, so add `--read-write` again if you use write access:

   ```bash
   ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.5.7
   ```

2. Quit and reopen Claude Desktop.

Check with `docker run --rm sentinelone/secops-mcps:1.5.7 versions` (Node `v24.22.1`).

---

## 1.5.5 to 1.5.6

A security update to read-only mode in `s1-secops-mcp`. Nothing to migrate: credentials, profiles, output folders and the plugin (1.3.16) carry over.

1. Re-run `install` with the `1.5.6` image and the same options as before. `install` writes the mode you ask for, so add `--read-write` again if you use write access:

   ```bash
   ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.5.6
   ```

2. Quit and reopen Claude Desktop.

Check with `docker run --rm sentinelone/secops-mcps:1.5.6 versions`.

---

## 1.5.4 to 1.5.5

**s1-secops-mcp is now read-only by default.** Every tool call that would change your tenant is refused before any network request, with a message that explains how to enable write. Read and query tools are unchanged. purple-mcp, VirusTotal and Shodan are not affected, and their pins are the same as in 1.5.4.

**What stops working until you opt in:**

| Area | Refused while read-only |
|---|---|
| Alert triage | `uam_add_note`, `uam_set_status`, `uam_set_verdict`, `uam_assign_alert` |
| Alert ingest | `uam_post_alert`, `uam_ingest_alert` |
| Content deployment | `sdl_put_file`, `sdl_delete_file`, `sdl_create_dashboard`, `sdl_share_dashboard`, `sdl_save_dashboard_layout`, `sdl_delete_dashboard`, `ha_import_workflow`, `ha_delete_workflow` |
| Log ingest | `hec_ingest` |
| Mgmt Console API | `s1_api_put`, `s1_api_patch`, `s1_api_delete`, and `s1_api_post` except allowlisted query POSTs (for example detection rule creation, IOC creation and endpoint actions are refused) |
| PowerQuery | `powerquery_run` with `\| savelookup` |

Skills that deploy content or triage alerts report the refusal and the steps to enable write. No data changes while read-only. If you only investigate, hunt and report, there is nothing to do beyond the image upgrade.

**Upgrade:**

1. Re-run the install command (macOS/Linux one-liner or the Windows one in [1.5.0, 1.5.1 or 1.5.2 to 1.5.3](#150-151-or-152-to-153)). It installs the newer launcher, rewrites your entries with the current tag and pulls the image. Pass your usual options again (`--profile P`, `--output-dir DIR`, `--claude-md FILE`).
2. **To keep write access**, add `--read-write` (Windows: `-ReadWrite`) to that command. It writes `"S1_READ_ONLY": "false"` into the `s1-secops-mcp` entry and prints a NOTICE. Without the flag, `install` prints a read-only notice.
3. Install plugin `1.3.16` (Cowork → Customize → Browse plugins → upload → **Replace**).
4. Quit and reopen Claude Desktop.

**Enable write for other install methods:**

| Install method | Enable write | Return to read-only |
|---|---|---|
| Docker launcher, macOS or Linux | `~/.local/bin/s1-secops-mcp-launch.sh install --read-write` | Run `install` without the flag |
| Docker launcher, Windows | `powershell -NoProfile -ExecutionPolicy Bypass -File $HOME\bin\s1-secops-mcp-launch.ps1 install -ReadWrite` | Run `install` without the flag |
| Claude Desktop extension (`.mcpb`) | Turn off **Read-only mode (recommended)** in the extension settings | Turn it back on |
| Node install | Add `"S1_READ_ONLY": "false"` to the `env` block of the `s1-secops-mcp` entry | Remove the line |
| Plain `docker run` | `-e S1_READ_ONLY=false` | Omit it |

Restart Claude Desktop after any change. Any value other than `false`, `0`, `no` or `off` keeps read-only. Use a token whose console role covers only the changes you intend; the role, not this setting, is the authoritative control. Full reference: [read-only.md](./read-only.md).

**Check:** the server's startup log shows a `Mode:` line; `~/.local/bin/s1-secops-mcp-launch.sh status` includes an `S1_READ_ONLY` line noting that the setting lives in the client config; `docker run --rm sentinelone/secops-mcps:1.5.6 versions` lists the bundled pins; `docker run --rm sentinelone/secops-mcps:1.5.6 notices` prints the new third-party notices.

Nothing else to migrate: credentials, profiles, output folders and the CLAUDE.md override carry over unchanged.

---

## 1.5.3 to 1.5.4

Image 1.5.4 added a fourth, **optional** MCP server, Shodan (`shodan-mcp`). From 1.6.0 that server
is gone and Shodan host and DNS lookups are built-in tools of `s1-secops-mcp`
([1.5.7 to 1.6.0](#157-to-160)), so steps 2 and 3 below now only store the key: no `shodan` entry
is written.

The bundled s1-secops-mcp moves to 1.5.4 for one fix. In the image, `outputFile` used to report
success for a path inside the container (`/tmp`, `/home/node`), and the file was lost when the
container exited. It is now refused unless a folder is shared with `install --output-dir`, and every
refusal says to run that. If you write exports, pass `--output-dir` in step 1.

1. **Pull the new tag** by re-running the install command (macOS/Linux one-liner or the Windows one in
   [1.5.0, 1.5.1 or 1.5.2 to 1.5.3](#150-151-or-152-to-153)). It installs the newer launcher,
   rewrites your entries with the current tag and pulls the image. Pass your usual options again
   (`--profile P`, `--output-dir DIR`, `--claude-md FILE`).
2. **To add Shodan, store the key:** run `~/.local/bin/s1-secops-mcp-launch.sh setup` (Windows:
   `powershell -NoProfile -ExecutionPolicy Bypass -File $HOME\bin\s1-secops-mcp-launch.ps1 setup`)
   and enter `SHODAN_API_KEY` from [account.shodan.io](https://account.shodan.io) (Account page,
   API key). Press Enter at every other prompt to keep the current values, and at the Shodan prompt
   to skip it.
3. Quit and reopen Claude Desktop. With the key stored, the built-in `ti_shodan_host` and
   `ti_shodan_dns` tools are listed.

---

<a id="150-or-151-to-152"></a>

## 1.5.0, 1.5.1 or 1.5.2 to 1.5.3

No config changes beyond the image tag, with two exceptions noted below (both from 1.5.2). What changed:

- **One global token, any account or site (1.5.3, issue #111):** with a global or multi-account
  token, `scope: "<accountId>"` or `"<accountId>:<siteId>"` on `powerquery_run`,
  `powerquery_enumerate_sources` and `powerquery_schema_discover` now narrows the query. Before
  1.5.3 the scope was sent only as an `S1-Scope` header, which the query API does not apply
  for a multi-account user, so a scoped query answered for every account. `uam_list_alerts`
  gains `scopeIds`/`scopeType`, `ha_list_workflows` gains `accountIds` and `nameContains`,
  `ha_delete_workflow` deactivates an active workflow before deleting it, and
  `uam_available_actions` uses the alert's own account. Nothing changes for an account-level token
  (verified: same counts). If you relied on an "unscoped-looking" result from a scoped call on a
  multi-account token, expect smaller, correct numbers now.
- **Security (from 1.5.1):** the VirusTotal MCP inside the image ships `proxy-addr` 2.0.8
  (CVE-2026-90711, critical) and `@modelcontextprotocol/sdk` 1.32.1 (CVE-2026-104850, high). Neither
  was reachable in the stdio server, but both cleared image scans.
- **One console token (from 1.5.2):** the optional second token `S1_CONSOLE_API_TOKEN_SINGLE_SCOPE` and the
  `tokenKind` parameter of the `s1_api_*` tools are removed. An endpoint that refuses a token whose
  user spans several accounts (error 4030010, e.g. IOC writes) now returns a hint: use a token minted
  at a single account or site, in its own keychain profile (`s1-secops-mcp setup --profile <name>`),
  and run a second MCP entry with `S1_PROFILE=<name>`.
- **`S1_SCOPE` is `<accountId>` or `<accountId>:<siteId>` (from 1.5.2):** setup refuses a group part, which every
  SDL and PowerQuery tool rejected anyway.

Upgrade with the install command (it also installs the newer launcher, which adds `install` and
`config`). **Windows: required.** Earlier Windows launchers held each request from Claude Desktop until the
connection closed, so servers timed out in Cowork; the new launcher fixes it. macOS or Linux:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
```

Windows (PowerShell):

```powershell
$f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
```

It rewrites the `s1-secops-mcp` entry with the current tag and your real path, removes the old
`purple-mcp`, `virustotal` and `shodan` entries (from 1.6.0 those are built-in tools), keeps your
other servers, saves a backup of the old config, pulls the image and keeps your
stored credentials. If you used `S1_PROFILE`, an output folder or your own CLAUDE.md, pass them
again (`--profile P`, `--output-dir DIR`, `--claude-md FILE`). Then quit and reopen the client.

If you stored a single-scope token, it stays in the keychain but nothing reads it, and `status` and
`forget` no longer list it. Delete it by hand: macOS
`security delete-generic-password -s sentinelone-mcp -a <profile>:S1_CONSOLE_API_TOKEN_SINGLE_SCOPE`,
Linux `secret-tool clear service sentinelone-mcp username <profile>:S1_CONSOLE_API_TOKEN_SINGLE_SCOPE`,
Windows `cmdkey /delete:<profile>:S1_CONSOLE_API_TOKEN_SINGLE_SCOPE.sentinelone-mcp`. A stored
`S1_SCOPE` with a group part is refused at the next `setup`; re-enter it as `<accountId>:<siteId>`.

---

## 1.4.x to 1.5.0

1.5.0 is a breaking release. Budget ten minutes.

### Breaking changes

| Change | What breaks | What to do |
|---|---|---|
| **No `credentials.json`** | Every file location is gone: `S1_CREDS_FILE`, `COWORK_WORKSPACE`, the working-directory walk-up, `~/mnt/*`, `CLAUDE_CONFIG_DIR`, `~/.config/sentinelone`, `~/.claude/sentinelone`. The plugin's SessionStart hook (`bootstrap_creds.sh`) and both `scripts/bootstrap_creds.sh` copies are deleted. | Move the values into the OS keychain with `s1-secops-mcp setup --import-json <file>`, then delete the file. |
| **Credentials resolve from env, then the OS keychain** | Nothing reads a file any more. | `s1-secops-mcp setup` stores values (service `sentinelone-mcp`, account `<profile>:<NAME>`); `s1-secops-mcp status` shows where each resolves from. |
| **No HTTP transport** | `--transport http`, bearer tokens (`MCP_BEARER_TOKENS*`), the team VM deployment (`mcp/s1-secops-mcp/deploy/`: `install.sh`, systemd, Caddy, the bridge) and its guide are removed. The server speaks stdio only. | Each user runs their own server (Docker launcher or Node) with their own credentials. Decommission any shared VM. |
| **Docker launcher instead of `-e`** | Configs that pass tokens with `docker run -e` and an `env` block still start, but they keep tokens in plaintext and in `docker inspect`. The documented configs no longer do this. | Run the launcher's `install` (Step 2): it copies the launcher to `~/.local/bin/` (Windows: `%USERPROFILE%\bin\`) and points each server entry at that copy. |

### Step 1: move credentials into the keychain

If you used a `credentials.json`:

```bash
s1-secops-mcp setup --import-json /path/to/credentials.json
s1-secops-mcp status          # every value should read "keychain"
rm /path/to/credentials.json
```

Also delete the copies the old hook made (`~/.claude/sentinelone/credentials.json`, `~/.config/sentinelone/credentials.json`, any `.sentinelone/credentials.json` in a project) and remove the file from Cowork projects' **Add files** lists.

If your tokens were in the `env` blocks of `claude_desktop_config.json` instead, run `s1-secops-mcp setup` (or, Docker-only, the launcher's `setup`, which `install` in Step 2 runs for you) and enter the same values when prompted. Back up the config first (`cp claude_desktop_config.json claude_desktop_config.json.bak`), and delete the backup once the new setup works, because it still holds the tokens.

No Node on the machine? `s1-secops-mcp-launch.sh setup` (macOS, Linux), `s1-secops-mcp-launch.ps1 setup` (Windows), or `python3 mgmt-console-api/scripts/s1_keystore.py setup` from a skills checkout (macOS, Linux) store the same entries.

### Step 2: the launcher, the image and the config

One command installs the launcher to `~/.local/bin/`, rewrites the Docker entries in
`claude_desktop_config.json` (with a dated backup of the old file), pulls the image and runs
`setup` if no token is stored. macOS or Linux:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
```

Windows (PowerShell):

```powershell
$f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
```

The launcher has to live outside `~/Documents`, `~/Desktop` and `~/Downloads` on macOS (including a
repo clone there), because macOS blocks Claude Desktop's `/bin/sh` from running scripts in those
folders; `install` puts it in `~/.local/bin/`.

### Step 3: the plugin

Install plugin `1.3.13` (Cowork → Customize → Browse plugins → upload → **Replace**). It drops the SessionStart hook and rewrites every skill to use the MCP tools as the primary path, with the Python clients documented as host-only.

### Step 4: the config

Step 2 already wrote the `s1-secops-mcp` entry, and removed older entries that ran the launcher
under another name (including `purple-mcp`, `virustotal` and `shodan`, which are built-in tools
from 1.6.0). Open the config and delete any token still
left in other entries, then delete the `.bak-` copy `install` made once the new setup works, because
it may still hold tokens. To see the entries for this machine, or to configure another client by
hand, run `~/.local/bin/s1-secops-mcp-launch.sh config`: it prints the entry with your real path (JSON
does not expand `~` or `$HOME`, so never type the path yourself). Keep `--image` before the server
name in a hand-written entry: anything after the server name is passed to the server inside the
container, which rejects it.

Node installs: `"command": "s1-secops-mcp"` (or `node /path/to/s1-secops-mcp/index.js`) with no `env` block. Remove any `--transport http` argument and any `MCP_BEARER_TOKENS*` variable. Claude Code users: re-register without `--env` (`claude mcp add s1-secops-mcp -- s1-secops-mcp`) and remove tokens from `~/.claude.json` and project `.mcp.json` files.

Then **restart Claude Desktop**.

### Step 5: verify

```text
smoke test s1 secops skills
```

Or from a terminal:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"0.1"}}}' \
  | ~/.local/bin/s1-secops-mcp-launch.sh s1-secops-mcp
```

Expect `serverInfo.name = "s1-secops-mcp-server"`, `version = "1.7.1"`, a `Tools:` line on stderr (73 registered; 69 to 73 listed depending on the threat-intel keys you stored), and `configured` for each surface whose values you stored. Confirm no token remains in your client config:

```bash
grep -E 'eyJ|S1_CONSOLE_API_TOKEN|S1_HEC_TOKEN|VIRUSTOTAL_API_KEY' ~/Library/Application\ Support/Claude/claude_desktop_config.json || echo "clean"
```

### New in 1.5.0 worth using

- `powerquery_run` takes `queryType: "LOG"` (every parsed field per event, server cap 5000 per query or slice), `slices` (2-15) with a `merge` spec for long windows, and `outputFile` for bulk results.
- `s1_api_download` saves binary responses (RemoteOps fetch-files, threat file fetch, exports) to disk and returns size, sha256 and content type.
- `ha_export_workflow` and `s1_api_get` take `outputFile`.
- Token values are masked in all tool output and logs.

Full tool reference: [mcp-tools.md](./mcp-tools.md).

### Troubleshooting 1.5.0

| Symptom | Cause and fix |
|---|---|
| `/bin/sh: .../s1-secops-mcp-launch.sh: Operation not permitted` in the MCP log (macOS) | The config points at a launcher under `~/Documents`, `~/Desktop` or `~/Downloads`, where macOS blocks Claude Desktop's shell from running it. Run the Step 2 command again: it installs the launcher to `~/.local/bin/` and rewrites the config. |
| `ENOENT` or `No such file or directory` for the launcher in the MCP log | The `command` path was typed by hand and does not exist. Run the Step 2 command again, which writes your real path. |
| `S1 Mgmt API: NOT configured` | No value reached the server. `s1-secops-mcp status` shows what resolves; check `S1_PROFILE` if you stored values under a named profile. |
| `OS keychain unavailable: secret-tool not found` | Linux without libsecret tools. Install `libsecret-tools` / `libsecret`, or use environment variables from a secret manager. |
| D-Bus or `locked collection` errors on Linux | No unlocked Secret Service in this session (common on headless hosts and over SSH). Unlock the keyring or use environment variables. |
| `optional dependency @napi-rs/keyring is not installed` | Windows Node install: `npm install @napi-rs/keyring`, or use the Docker launcher. |
| `outputFile ... is outside the allowed output directories`, or (1.5.4+) `... refused: no output folder is shared with this container` | Under Docker, run `~/.local/bin/s1-secops-mcp-launch.sh install --output-dir <folder>` (Windows: `-OutputDir`), restart Claude Desktop, and write inside that folder. `S1_OUTPUT_DIRS` in the client config has no effect under Docker. With the Node server, write inside your home or temp directory, or set `S1_OUTPUT_DIRS`. |
| A skill asks you to run `s1-secops-mcp setup` | That is the intended behaviour when a value is missing. Do not paste tokens into the chat. |

---

## Older: 1.2.x / 1.3.x to 1.4.x

Keep this section only if you are coming from a release older than 1.4.0. Image tags at or below `1.3.3` were republished with different contents and do not reliably identify what is inside; move to a current tag. Apply these changes, then continue with [1.4.x to 1.5.0](#14x-to-150) for the credential and config steps; do not stop at the 1.4.x `env`-block config.

### The plugin

The plugin was renamed from `sentinelone-skills` to `s1-secops-skills`. A plugin's name is its installed identity, so this reads as a **different plugin**: the old one will not update in place.

1. Remove the old `sentinelone-skills` plugin.
2. Install `s1-secops-skills` from the marketplace.

Confirm afterwards that the skills are the new ones, not a stale cache:

```bash
for f in /var/folders/*/*/T/claude-hostloop-plugins/*/skills/sdl-api/SKILL.md; do
  [ -f "$f" ] || continue
  printf 'stale-markers=%s  %s\n' \
    "$(grep -c 'SDL_XDR_URL\|c\.keys\[' "$f")" "${f##*hostloop-plugins/}"
done
```

`stale-markers=0` means you are on the new skills. Anything above zero is an old cache still in place.

### The config

| Change | From | To |
|---|---|---|
| Server key | `"sentinelone-mcp"` | `"s1-secops-mcp"` |
| Dispatcher argument | `sentinelone-mcp` | `s1-secops-mcp` |
| Image | `s1-mcps:1.2.x` | `sentinelone/secops-mcps:1.7.1` via the launcher |
| purple-mcp variables | `PURPLEMCP_CONSOLE_BASE_URL`, `PURPLEMCP_CONSOLE_TOKEN` | `S1_CONSOLE_URL`, `S1_CONSOLE_API_TOKEN` in the keychain. purple-mcp is no longer in the image; Purple AI questions are the built-in `purple_ai_query` tool |

Delete outright: `SDL_XDR_URL`, `SDL_CONFIG_READ_KEY`, `SDL_CONFIG_WRITE_KEY`, `SDL_LOG_READ_KEY`, `SDL_LOG_WRITE_KEY`. Nothing replaces them. The console API token authorises every SDL operation, and the SDL base is derived from `S1_CONSOLE_URL` as `<console>/sdl`.

### Scripts of your own

`SDLClient.keys` no longer exists, so this raises `AttributeError`:

```python
c = SDLClient()
c.keys["log_read_key"] = ""        # remove
c.keys["config_read_key"] = ""     # remove
c.keys["config_write_key"] = ""    # remove
```

Delete those lines. Nothing replaces them; the client uses the console token for every method. `SDLClient` also fails fast at construction when `S1_CONSOLE_API_TOKEN` is absent from both the environment and the keychain.

| Symptom | Cause and fix |
|---|---|
| `manifest unknown` / image pull fails | Tag typo, or an MCP version used as an image tag. Use the exact image tag (`1.6.1`). |
| `entrypoint: unknown command 'sentinelone-mcp'` | The dispatcher argument still says the old name. Change it to `s1-secops-mcp`. |
| Skills still mention `SDL_XDR_URL` or `c.keys[...]` | An old plugin cache. Re-check with the loop above. |
| `AttributeError: 'SDLClient' object has no attribute 'keys'` | A script still force-clears scoped keys. See above. |

Per-MCP logs: `~/Library/Logs/Claude/mcp-server-<name>.log` on macOS; on Windows, the `logs` folder next to the config Claude Desktop reads (for an MSIX install, `%LOCALAPPDATA%\Packages\Claude_<id>\LocalCache\Roaming\Claude\logs\`).

---

## Remote edition

The remote (HTTP) edition ([remote-server.md](./remote-server.md)) upgrades in one step that covers the server and the skills, and keeps your settings: the console URL and token, the access key, the port, read-only or write mode, and the public URL.

**Local install.** Update your copy of the repository, or leave a clone as it is (the upgrade pulls it), then double-click `mcp/remote/Upgrade-macOS.command` or `mcp/remote/Upgrade-Windows.cmd`, or run:

```bash
mcp/remote/install/install.sh --upgrade
```

```powershell
powershell -ExecutionPolicy Bypass -File mcp\remote\install\install.ps1 -Upgrade
```

The upgrade pulls a clone (`--no-pull` / `-NoPull` skips that), rebuilds the image, restarts the server in the same mode, replaces the 10 skills in `~/.copilot/skills` and the `sentinelone-soc` agent, prints the version and lists the Copilot Studio files that changed. A copy made by the one-command install updates when you run that command again. Then quit VS Code completely and open it again, so it reads the new skills and tool list.

**Cloud kits.** From a checkout of the new version, run the same `up` command you deployed with (`mcp/deploy/azure/deploy.sh up`, `mcp/deploy/aws/deploy.sh up` or `mcp/deploy/gcp/deploy.sh up`), with the same `--name` and, on Google Cloud, the same `--project`. It builds and deploys the new image and keeps your other settings ([self-hosting-cloud.md](./self-hosting-cloud.md)).

**Your own reverse proxy.** Pull the new `sentinelone/secops-mcps:<version>` tag or rebuild from [`mcp/docker/Dockerfile`](../../../mcp/docker/Dockerfile), then recreate the container with the same settings and the `serve` command ([self-hosting-reverse-proxy.md](./self-hosting-reverse-proxy.md#upgrade)).

**Copilot Studio.** The server URL and access key stay the same, so the connection keeps working; a dev tunnel keeps its URL until it expires. Copilot Studio keeps its own copies of the agent instructions, the skills and the knowledge file, from `plugins/s1-secops-skills/dist/copilot/studio/`. A local upgrade names the ones that changed, and those to remove; for a cloud or proxy deployment, compare that folder between the old and new versions. Update each in the agent on the **Build** tab:

| Changed file | What to do |
|---|---|
| `studio/skills/<skill>.zip` | Under **Skills**, select the skill, choose **...** then **Replace**, and pick the new zip |
| `studio/agent-instructions.md` | Replace all the text under **Instructions** with the new file, or choose **Upload** and pick it |
| `studio/knowledge/00-soc-analyst-operating-guide.md` | Under **Knowledge**, remove the file, then add the new one with **+** |

Keep only the knowledge files that `studio/knowledge/` holds. Save the agent, and publish it again if others use it. When the tool list changes, Copilot Studio shows the new list within a day; to see it at once, create a new connection ([Refresh the tool list](./copilot-studio.md#refresh-the-tool-list)).

**Gemini web app.** The server URL and the connector stay the same. Gemini keeps its own copies of the skills, from `plugins/s1-secops-skills/dist/gemini/`. Compare that folder between the old and new versions, then open each changed skill under **Customize** > **Skills**, choose **Replace** and pick the ZIP. Replace a skill and its companion skills together. Upload any ZIP you do not have yet. Then start a new chat ([Gemini web app: Upgrading](./gemini.md#upgrading)).

**ChatGPT on the web.** The server URL and the sign-in stay the same. Replace the skills with the plugin ZIP from `plugins/s1-secops-skills/dist/chatgpt/`, or have an admin publish it, and replace the project instructions. Choose **Refresh tools** in the server's plugin settings. Then start a new chat ([ChatGPT: Upgrading](./chatgpt.md#upgrading)).

**Codex and Grok Build.** With a team server, only the plugin needs an update: see [Codex](./chatgpt.md#upgrading) and [Grok Build](./grok.md#upgrading). **Grok on the web** keeps its connector: upload the new skill ZIPs ([Grok: Upgrading](./grok.md#upgrading)), then start a new chat.

**Going back.** In a clone, check out the earlier version (after `git fetch --unshallow` if the one-command install made the clone), then run `mcp/remote/install/install.sh --upgrade --no-pull` (`-Upgrade -NoPull` on Windows). The settings carry over the same way. On a cloud kit, run `up` from a checkout of the earlier version.

## Moving from the earlier Copilot or AWS Quick packages

If you installed the earlier separate Copilot or Quick package, move to the builds in this repository as below. Your SentinelOne console token and settings carry over; only the files you imported into the clients change.

### GitHub Copilot (VS Code, Copilot CLI and Copilot Studio)

1. **Get this repository.** Use the one-command install in [copilot-vscode.md](./copilot-vscode.md#route-2-one-command), or download or clone it and open its `mcp/remote/` folder.
2. **Run the installer or the upgrade.** Double-click `mcp/remote/Install-macOS.command` or `mcp/remote/Install-Windows.cmd` (the `Upgrade-` files do the same with `--upgrade`), or run `mcp/remote/install/install.sh --upgrade` (Windows: `powershell -ExecutionPolicy Bypass -File mcp\remote\install\install.ps1 -Upgrade`).
3. **What carries over.** On its first run the installer moves the earlier package's settings folder, `~/.config/s1-secops-mcp-copilot` (Windows: `%LOCALAPPDATA%\s1-secops-mcp-copilot`), to `~/.config/s1-secops-mcp-http` (Windows: `%LOCALAPPDATA%\s1-secops-mcp-http`). That folder holds the console URL and API token, the access key, the saved port, image, read-only or write mode and public URL, and a dev tunnel's details. On macOS and Linux the installer also changes the line in your shell profile that loads the access key to the new folder. The move happens once, and only when the new folder does not exist yet. The server keeps the same container name (`s1-secops-mcp`) and Copilot registration (`s1-secops`), so the installer replaces both in place and installs the 10 skills and the agent again.
4. **Copilot Studio.** The server URL and access key stay the same. Replace the agent's instructions, the 10 skills and the knowledge file with the files in the plugin's `dist/copilot/studio/` folder, as described under [Remote edition](#remote-edition), then save and publish the agent.
5. Quit VS Code completely and open it again, so it reads the new skills and tool list. When everything works, delete the earlier package's folder.

### AWS Quick

1. **Connector.** Run `~/.local/bin/s1-secops-mcp-launch.sh install --quick` (Windows: `powershell -NoProfile -ExecutionPolicy Bypass -File $HOME\bin\s1-secops-mcp-launch.ps1 install -Quick`), or the Step 1 command in [aws-quick.md](./aws-quick.md#step-1-install-the-launcher-and-store-credentials) if the launcher is not installed. Add `--read-write`, `--output-dir` or `--profile` if you used them. Your stored credentials are kept. In Quick, remove the old `s1-secops-mcp` connector and import the file the command prints ([Step 2](./aws-quick.md#step-2-add-the-s1-secops-mcp-connector)).
2. **Skills.** Delete the skills you imported from the earlier package's folders, and upload the ten ZIPs from the plugin's `dist/quick/` folder instead ([Step 3](./aws-quick.md#step-3-add-the-skills)).
3. **Knowledge.** If you added the earlier package's folder under **Knowledge** > **Local folders**, remove it, then attach the persona file from `dist/quick/` ([Step 4](./aws-quick.md#step-4-add-the-soc-analyst-persona)).

## Rolling back

Restore the config backup and reinstall the previous plugin:

```bash
cd ~/Library/Application\ Support/Claude
cp claude_desktop_config.json.bak claude_desktop_config.json
```

**Back to 1.6.5.** Run `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.5` (add your usual options), reinstall plugin 1.4.10, and restart the client. Requests then carry no `s1-secops-mcp` User-Agent, and the macOS and Linux launcher you keep still exits with the container; the incident post-mortem report solution is not in plugin 1.4.10.

**Back to 1.6.4.** Run `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.4` (add your usual options), reinstall plugin 1.4.9, and restart the client. `powerquery_run` then returns no `elapsedMs` or completeness flags, takes no `previewRows` or `logRowFormat`, and a query that opens with a typed join returns HTTP 400.

**Back to 1.6.2.** Run `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.2` (add your usual options), reinstall plugin 1.4.2, and restart the client. `uam_get_alert` and `uam_list_alerts` then return no account or site fields, and `uam_get_alert` no history.

**Back to 1.6.1.** Run `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.1` (add your usual options), reinstall plugin 1.4.2, and restart the client. `dac_apply` then takes `expectedSummary` only.

**Back to 1.6.0.** Run `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.0` (add your usual options), reinstall plugin 1.4.1, and restart the client. `dac_*` and `asset_inventory_*` are not in 1.6.0.

**Back to 1.5.7.** Restore the `.bak-` config copy that `install` saved before the 1.6.0 upgrade (it still has the `purple-mcp`, `virustotal` and `shodan` entries), or run `~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.5.7` for the `s1-secops-mcp` entry alone. Then restart the client. The 1.6.0 launcher refuses the removed server names, so restoring those three entries also needs the 1.5.7 launcher.

**Rollback target: `1.4.10`.** `sentinelone/secops-mcps` carries `1.7.1`, `1.7.0`, `1.6.9`, `1.6.8`, `1.6.7`, `1.6.6`, `1.6.5`, `1.6.4`, `1.6.3`, `1.6.2`, `1.6.1`, `1.6.0`, `1.5.7`, `1.5.6`, `1.5.5`, `1.5.4`, `1.5.3`, `1.5.2`, `1.5.1`, `1.5.0` and `1.4.10`; tags are immutable, so `:1.4.10` is the exact earlier build. Any image before `1.5.5` has no read-only mode: every tool can write, whatever `S1_READ_ONLY` says. Note that 1.4.10 reads tokens from the config `env` block or a `credentials.json`, so rolling back puts plaintext tokens back on disk. Once you return to 1.5.x, delete the backup and run `s1-secops-mcp forget` only if you also want the keychain entries gone.
