# Agentic attack frameworks

AI agent attack frameworks hand an intrusion to agents that plan, run real attack tools and keep
going until they reach the goal. They work at machine speed, run tools in parallel and leave markers
of their own. The `ag_` hunts find both the markers of each known framework and the behaviour of an
attacking agent, whatever framework it runs on. They are adapted from
[agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT License,
Copyright (c) 2026 ThreatDefence Pty Ltd and contributors; license text in
`assets/iocs/LICENSE-agentic-attack-detections`).

## What you get

- **Framework hunts** (`ag_<framework>_*`): a framework's markers on hosts (processes, command
  lines, files, install paths), in web, WAF, proxy and DNS logs (user agents, console and API routes,
  probe strings, domains), and in cloud and identity logs.
- **Behaviour hunts** (`ag_bhv_*`): what an attacking agent does, so a renamed, modified or unknown
  framework is still found.
- **AI agent activity hunts** (`ag_ai_*`): prompts, tool calls, MCP servers and skills of the AI tools on
  your own endpoints, as recorded by the SentinelOne agent.
- **Published indicators** (`assets/iocs/agentic-attack-frameworks.txt`): the frameworks' addresses,
  domains, URLs and hashes, for the IOC sweep.
- **The standard pipeline**: every `ag_` hunt compiles per source, runs in Tier 0 and escalates like
  any other hunt. A source without a hunt's fields is skipped for that leg and reported as a coverage
  gap. The hunt files in `assets/hunts/` hold each hunt's logic and description.

Three roles carry most of the web and cloud signal:

| Role | Carries | Typical sources |
|---|---|---|
| `user_agent` | HTTP user agent | Proxy, secure web gateway, WAF, web server, CDN, cloud audit |
| `url` | Full URL, URL path and query string | Proxy, WAF, web server |
| `error_code` | API error code (`Client.DryRunOperation`, `AccessDenied`) | Cloud audit logs |

WAF, CDN and web server sources classify as `proxy`, DNS servers as `network` and Azure resource logs
as `cloud`, so these hunts reach them (`field-roles.md`).

## Behaviour hunts

The 75 behaviour hunts by theme:

| Theme | Catches |
|---|---|
| Agent and model traffic | An AI agent CLI driving attack tools, servers calling model APIs, agent page readers, probes for AI assistant and MCP config files |
| Model access hijacking (LLMjacking) | Bedrock models listed then invoked by one identity, invalid-request access tests, model access enabled through the API, identities invoking models for the first time, invocation logging or guardrails deleted, Azure OpenAI and AI Services keys listed |
| Local models | Model servers (Ollama, llama.cpp, llamafile, vLLM, text-generation-inference) starting on a host, and model weights (GGUF files, Ollama model blobs) written to disk |
| Web probing and exploitation | Exploit and SSRF probes, path and config sweeps, bursts of tool user agents from one address, scripts written into web folders, web and database services starting tools |
| Credential and secret harvesting | Password sprays at machine speed, Kerberos enumeration, cloud secret and Key Vault reads, Terraform state reads, secret file searches |
| Cloud reconnaissance and access | Permission mapping, DryRun and access-denied sweeps, scripted Graph bursts, new application credentials or roles, instance access changes, remote run commands, deleted diagnostic settings |
| Kubernetes | Admin roles bound at run time, commands run in pods, privileged or host-level pods, secrets read across namespaces or for the whole cluster, tokens minted by a service account, permission listing and forbidden-call sweeps |
| Developer supply chain | The AI Hulud worm: its loader started from a repository's `.github` folder, its runtime cache and its endpoint; coding-assistant settings and rules written by another process |
| Host persistence and movement | SSH key and boot script persistence, memory-only or kernel-worker lookalike processes, network logon fan-out, remote process listing bursts |
| Command and control | Request-collection and callback services, transfer tools calling tunnels, AdaptixC2, VShell and FRP or NPS tunnels |

### Kubernetes

The eight `ag_bhv_k8s_*` hunts read the Kubernetes API server audit log, in which every request names its
caller. Run them with `--hunts 'ag_bhv_k8s_*'`.

| Hunt | Finds | Severity |
|---|---|---|
| `ag_bhv_k8s_admin_binding` | A binding to cluster-admin, admin or edit created at run time | medium |
| `ag_bhv_k8s_privileged_pod` | A pod created with the host PID or network namespace, a privileged container or init container, or a path from the node | medium |
| `ag_bhv_k8s_pod_exec` | A service account running commands in a pod | medium |
| `ag_bhv_k8s_secrets_across_namespaces` | One service account reading secrets in two or more namespaces in five minutes | medium |
| `ag_bhv_k8s_cluster_secrets_list` | One request that lists the secrets of every namespace | medium |
| `ag_bhv_k8s_forbidden_sweep` | One identity refused on three or more resource types in five minutes | medium |
| `ag_bhv_k8s_token_minted` | A service account minting a token | low |
| `ag_bhv_k8s_permission_enum` | A service account listing its own permissions | low |

- **The source.** The endpoint and container agents do not collect this log. On Amazon EKS, turn on the
  `audit` control plane log and ingest it; the data source is then `EKS Logs`. Without the source the hunts
  are skipped: report that as a coverage gap.
- **The fields.** The hunts read the audit log's own names under `unmapped.*`
  (`unmapped.objectRef.resource`, `unmapped.user.username`) or the names the EKS integration writes
  (`resources.type`, `actor.user.name`). The `k8s_*` roles in `assets/roles.json` list both.
- **The audit level.** The role in a binding and the specification of a pod are in the request body, which
  the log holds only at the `Request` or `RequestResponse` level. With `Metadata` alone,
  `ag_bhv_k8s_admin_binding` and `ag_bhv_k8s_privileged_pod` have nothing to read.
- **The usual noise.** GitOps and installer accounts bind roles; certificate, ingress and secrets-sync
  controllers read secrets in many namespaces or list them all at start. Learn which service accounts do
  this, and look at the ones that do not.

## AI agent activity recorded by the SentinelOne agent

The SentinelOne agent can record what AI tools on an endpoint do: sessions, prompts, tool calls, MCP
servers and loaded skills. Six of the `ag_ai_*` hunts read those events, and the two indicator hunts
read the agent's `Behavioral Indicators` events. Together they show what the AI agent was asked and what
it tried, where the `ag_bhv_*` hunts show what its processes did. Run both:
`--hunts 'ag_ai_*,ag_bhv_*'`.

| Hunt | Finds | Severity |
|---|---|---|
| `ag_ai_policy_violation` | A prompt, response, tool call or skill evaluated as Violation, or blocked | medium |
| `ag_ai_approval_bypass` | An agent session that skips the approval of each action | medium |
| `ag_ai_tool_denied` | Three or more denied tool calls by one agent on one host | low |
| `ag_ai_tool_credential_access` | Tool call arguments that name SSH keys, cloud, Git, registry or Kubernetes credentials, browser logins, NTDS.dit or LSASS | high |
| `ag_ai_skill_tampering_indicator` | The `AiAgentSkillTampering` indicator: a process that is not an AI agent changed a skill | high |
| `ag_ai_infostealer_indicator` | The `AiAgentInfostealer` indicator: an AI agent accessed stored credentials | high |
| `ag_ai_mcp_server_first_seen` | An MCP server not seen in the 14-day baseline (baseline hunt) | low |
| `ag_ai_skill_first_seen` | A skill not seen in the 14-day baseline (baseline hunt) | low |

`AiAgentSkillTampering` and `AiAgentInfostealer` do not raise alerts by default. Nobody sees them
unless a hunt or a custom detection looks for them, so always run these two hunts.

### The events

All the AI events carry `event.category = 'ai'` under `dataSource.name = 'SentinelOne'`, and
`src.process.*` is the AI agent's process.

| `event.type` | Main fields |
|---|---|
| `AI Session Start`, `AI Session End` | `event.ai.session.startReason`, `endReason`, `workingDirectory`, `permissionMode` |
| `AI Prompt Submit` | `event.ai.prompt.content`, `origin`, `truncated` |
| `AI Prompt Completed` | `event.ai.response.content`, `status`, `truncated` |
| `AI Tool Call Start` | `event.ai.toolCall.name`, `type` (`builtin`, `mcp_tool`), `arguments` |
| `AI Tool Call End` | `event.ai.toolCall.name`, `status` (`Success`, `Denied`), `result` |
| `AI Skill Load` | `event.ai.skill.name`, `path`, `hash`, `scriptPaths` |

- Every event carries `event.ai.agent.name`, `event.ai.agent.version` and `event.ai.session.id`. Read
  one session in time order to see which prompt led to which tool call.
- The arguments are only on `AI Tool Call Start` and the status only on `AI Tool Call End`. Join them on
  `event.ai.toolCall.id`.
- MCP tool calls also carry `event.ai.mcpServer.name`.
- Prompts, responses, tool calls and skills carry `event.ai.evaluation.verdict` (`Clean`, `Violation`)
  and `event.ai.evaluation.action` (`None`, `Blocked`). The reasons are an array: query
  `event.ai.findings[*].name` and `event.ai.findings[*].category`. `event.ai.findings.name` returns
  nothing and gives no error.
- Prompt and response text can hold personal data and secrets. Keep it out of the report and cite the
  session id.

### No AI activity, or no AI telemetry

An empty result for `event.category = 'ai'` has two meanings, so check before you write "no AI use".
This query counts AI sessions and starts of common AI tools per endpoint:

```text
dataSource.name='SentinelOne' event.type in ('Process Creation', 'AI Session Start')
| let ai = event.type == 'AI Session Start' ? 1 : 0,
      tool = (event.type == 'Process Creation' and tgt.process.name matches '(?i)^(claude|codex|gemini|cursor|windsurf|ollama|opencode)(\\.exe)?$') ? 1 : 0
| group ai_sessions = sum(ai), ai_tool_starts = sum(tool) by endpoint.name
| filter ai_sessions > 0 or ai_tool_starts > 0
| sort -ai_tool_starts
| limit 100
```

| Result | Meaning | Report as |
|---|---|---|
| `ai_sessions` above 0 | The endpoint sends AI telemetry | Covered |
| `ai_tool_starts` above 0, `ai_sessions` 0 | An AI tool runs and its activity is not recorded | A coverage gap, with the endpoints |
| No rows | None of these tools started in the window. A tool with another process name, a tool that runs inside `node` or `python`, or AI used in a browser does not show here | No AI tool from the list seen, which is not proof of no AI use |

To close the gap, check these with the console owner:

- **Licences:** Endpoint Complete, Prompt for Employees, Prompt for AI code assistants and the Prompt
  Agentic AI add-on.
- **Endpoint:** Windows 11 or later with Windows agent 26.3 or later, and the AI security module and
  browser extension installed. Check the product documentation for other platforms.
- **Policy:** the AI Security engine on. Some event types can also need a policy override that turns on
  `promptSubmit`, `promptCompleted`, `sessionStart`, `sessionEnd`, `skillLoad`, `toolCallStart` and
  `toolCallEnd` under `deepVisibility.ai`. An agent applies only one policy override, so add these keys
  to the override it already has.

When telemetry is turned on after the schema cache was built, the `ag_ai_*` hunts are skipped with a
reason such as "role ai_permission_mode is not present", because the registry measures only fields the
cache shows. Limit two `LOG` searches to `dataSource.name='SentinelOne'` and the last 24 hours: one
for `event.category='ai'`, one for `event.type='Behavioral Indicators'`. Add the `event.ai.*` fields
from the first and the `indicator.*` fields from the second to the cached `SentinelOne` schema, then
build the registry again from `registry-plan`. The two indicator hunts need `indicator.name`, which a
normal schema sample can miss. The registry reads the last 24 hours unless you set `--hours`, so the
window must hold AI activity.

### Do not exclude AI tools

Do not add an exclusion for an AI tool, or for its hash, to quiet these hunts or the
alerts of a developer's machine. The agent then raises no alert and mitigates nothing for whatever that
tool starts, which is the access an attacker who steers the tool wants. Read the noise note of the hunt
and tune the one hunt or detection instead.

## ARTEX

The ARTEX hunts follow the framework from reconnaissance to command and control:

- **Reconnaissance**: its user agents (including `norma/0.4`, the WebFetch default of the agent
  library it builds on), not-found canaries and data markers in URLs, direct DNS to its public
  resolver list, and several of its image's tools from one source.
- **Hosts**: probe files and working folders, its shell shim and sandbox wrapper, web shells, and
  scheduled tasks posing as an Edge update.
- **The console itself**: the ARTEX server, runner or sandbox on a monitored host.
- **Cloud and identity**: ARTEX user agents and probe accounts in cloud audit, sign-in and SaaS logs.
- **Command and control**: reported ARTEX infrastructure.
- **The SerDia supply chain attack**: what the compromised updater writes and starts
  (`ag_artex_serdia_supply_chain`), the zz-numbered files ARTEX names after its tasks
  (`ag_artex_intent_numbered_files`), and the upload requests (`ag_artex_serdia_upload`).

The resolver and toolchain hunts count behaviour rather than names, so they still fire on a renamed
build. Run ARTEX with the behaviour hunts: `--hunts 'ag_artex_*,ag_bhv_*'`.

## Frameworks covered

Framework hunts exist for the frameworks below. AutoCVE, Chufeng Agent Core and exploit_agent publish
only network sensor signatures, YARA rules or source code, so they have no framework hunt; the
behaviour hunts still cover them. `ag_hexstrike_*` also selects the Hexstrike-redteam hunts.

| Framework | Hunt ids |
|---|---|
| 0security | `ag_zerosecurity_*` |
| Agent Zero | `ag_agent_zero_*` |
| Agentic Bug Hunter | `ag_agentic_bug_hunter_*` |
| AIDA | `ag_aida_*` |
| AIRecon | `ag_airecon_*` |
| Ares | `ag_ares_*` |
| ARIA-X | `ag_aria_x_*` |
| ARTEMIS | `ag_artemis_*` |
| ARTEX | `ag_artex_*` |
| AutoPentester | `ag_autopentester_*` |
| AutoPT | `ag_autopt_*` |
| AutoRedTeam | `ag_autoredteam_*` |
| Blitz Strike | `ag_blitzstrike_*` |
| BountyForge | `ag_bountyforge_*` |
| BreachWeave | `ag_breachweave_*` |
| BugTraceAI | `ag_bugtraceai_*` |
| CAI | `ag_cai_*` |
| Cain | `ag_cain_*` |
| Cairn | `ag_cairn_*` |
| CHYing-agent | `ag_chying_agent_*` |
| Clearwing | `ag_clearwing_*` |
| CLPZ | `ag_clpz_*` |
| Cochise | `ag_cochise_*` |
| CTF Agent | `ag_ctf_agent_*` |
| Custom AI Agent (burp-ai-agent) | `ag_burp_ai_agent_*` |
| Cyber-AutoAgent | `ag_cyber_autoagent_*` |
| cyber-harness | `ag_cyber_harness_*` |
| Cybermes | `ag_cybermes_*` |
| CyberStrike | `ag_cyberstrike_*` |
| CyberStrikeAI | `ag_cyberstrikeai_*` |
| DarkMoon | `ag_darkmoon_*` |
| Deadend CLI | `ag_deadend_cli_*` |
| Decepticon | `ag_decepticon_*` |
| Echidna | `ag_echidna_*` |
| Guardian | `ag_guardian_*` |
| H-Pentest | `ag_h_pentest_*` |
| hackingBuddyGPT | `ag_hackingbuddygpt_*` |
| HackSynth | `ag_hacksynth_*` |
| Hermes Agent | `ag_hermes_*` |
| HexStrike | `ag_hexstrike_*` |
| Hexstrike-redteam | `ag_hexstrike_redteam_*` |
| Incalmo | `ag_incalmo_*` |
| KaliGPT | `ag_kaligpt_*` |
| LazyOwn | `ag_lazyown_*` |
| LuaN1aoAgent | `ag_luan1aoagent_*` |
| MCP Kali Server | `ag_mcp_kali_server_*` |
| Mergen | `ag_mergen_*` |
| Mitsu | `ag_mitsu_*` |
| Nebula | `ag_nebula_*` |
| NeuroSploit | `ag_neurosploit_*` |
| numasec | `ag_numasec_*` |
| NyxStrike | `ag_nyxstrike_*` |
| Offensive prompt packs for coding agents | `ag_prompt_packs_*` |
| open-kritt | `ag_open_kritt_*` |
| OpenHack | `ag_openhack_*` |
| Pensar Apex | `ag_apex_*` |
| PentAGI | `ag_pentagi_*` |
| Pentest Agent Suite | `ag_pentest_agent_suite_*` |
| Pentest Copilot | `ag_pentest_copilot_*` |
| Pentest Harness | `ag_pentest_harness_*` |
| Pentest Swarm AI | `ag_pentestswarm_*` |
| pentest-ai | `ag_pentest_ai_*` |
| PentestAgent (GH05TCREW) | `ag_ghostcrew_pentestagent_*` |
| PentestAgent (nbshenxm, arXiv 2411.05185) | `ag_pentestagent_*` |
| PentestCode | `ag_pentestcode_*` |
| PentesterFlow | `ag_pentesterflow_*` |
| PentestGPT | `ag_pentestgpt_*` |
| RAPTOR | `ag_raptor_*` |
| RedAI | `ag_redai_*` |
| RedAmon | `ag_redamon_*` |
| REDCELL | `ag_redcell_*` |
| Sage (Mythic) | `ag_sage_mythic_*` |
| sapper-v2 | `ag_sapper_v2_*` |
| Shannon | `ag_shannon_*` |
| Strix | `ag_strix_*` |
| T3MP3ST | `ag_t3mp3st_*` |
| Vigilo | `ag_vigilo_*` |
| Virga | `ag_virga_*` |
| VulnBot | `ag_vulnbot_*` |
| Vulnerator AI | `ag_vulnerator_ai_*` |
| WormXGPT | `ag_wormxgpt_*` |
| Xalgorix | `ag_xalgorix_*` |
| Z3r0 | `ag_z3r0_*` |

## Running an agentic hunt

1. Loop A steps 1 and 2 as usual: run case, schema cache, registry.
2. Compile the agentic set on its own, or let it run inside a full Tier 0:

   ```bash
   python3 scripts/hunt_compile.py compile --case-dir <case> --registry <registry> --tier 0 --hunts 'ag_*'
   ```

   `--hunts` takes exact ids and prefixes ending in `*`: `ag_artex_*` is ARTEX alone, `ag_bhv_*`
   the behaviour hunts.
3. Sweep the published indicators (addresses, domains, URLs and hashes from the same project's
   feeds) as an IOC sweep:

   ```bash
   python3 scripts/dfir_select.py --case-dir <case> --iocs assets/iocs/agentic-attack-frameworks.txt
   python3 scripts/hunt_compile.py compile --case-dir <case> --tier 2 \
     --targets <case>/analysis/hunt/tier2_targets_ioc.json --name ioc
   ```

   Attacker addresses get reassigned: an address hit is a lead to check against the date the
   indicator was reported, and every match is decided with `ti_vt_lookup` (`threat-intel.md`).
4. Run, ingest and evaluate as in Loop A, then take any entity with a hit to Tier 2.

## Reading a hit

- The hunts detect behaviour and framework markers. A pentest marker (a tool name, a test domain, a
  proof file) labels a hit as the work of that framework; it never makes the hit benign.
- An authorised test with the framework is the usual benign explanation. Confirm it against the
  test's scope (hosts, accounts, window) before calling a hit authorised, and report it as
  authorised activity with the evidence. Activity outside that scope is a finding.
- Do not add suppressions, tenant overrides or private-pack exclusions that remove framework
  markers or test tooling. A suppression written for one test also hides the next intrusion that
  uses the same framework.
- A hit on one host or source is the start: hunt the same framework's other markers (the other
  `ag_<framework>_*` legs), its published indicators, and the behaviour hunts on the same entity.
  Hand a confirmed finding to soc-investigator.

## What the hunt format cannot carry

Some upstream logic has no equivalent in a single hunt: joins and sequences across event types or
sources (a page reader next to attack traffic from the same address, a server calling back to the
address that probed it), per-event time windows, second aggregations (median request gap, gap
between failures), regular expressions, HTTP method, response code and header fields, TLS and JA3
fingerprints, and YARA file content. The hunts carry the markers those rules start from. These
upstream details are not carried:

- **The caller's identity type.** The upstream Bedrock rules keep only IAM user keys and instance role
  sessions; no field role carries the identity type, so the `ag_bhv_bedrock_*` hunts match every
  caller and name the key type in their noise note. The list-then-invoke hunt keeps the order but not
  the 15-minute bound.
- **Exact patterns.** A contains match stands in for a pattern, so a hit can be wider than the upstream
  rule: `ag_openhack_web_probe` matches any path part that starts with `ph4-`, not only 8 or 10
  hexadecimal characters after a GET; `ag_artex_intent_numbered_files` needs one digit after `zz`, not
  four to six; `ag_artex_serdia_upload` does not check the order of the query parts; and
  `ag_bhv_ai_hulud_loader` matches `setup.js` in a `.github` folder anywhere in a command line.
- **The end of a path.** `ag_bountyforge_web` matches the literal `/api/v1/users/id` only where the source
  has the path in a field of its own, because a longer path such as `/users/identity` would match a
  contains.
- **Secrets across namespaces and the cluster-wide list in one hunt.** They are two hunts, because a list
  of the whole cluster has no namespace to count.
- **Five minutes from the first call.** The two Kubernetes counting hunts use fixed five-minute buckets, so
  calls on both sides of a bucket edge count apart.
- **A web client that reads the answers like an AI agent.** It needs page assets missing from a
  burst, Referer headers on followed links and the pauses between requests.
- **The web tripwire that names the model and harness.** It needs a decoy area planted on your site,
  and reads the declared model and the way leaked tokens come back from query strings.

For the rest, deploy the upstream rules as detections (SentinelOne PowerQuery and Sigma are both
published) with the mgmt-console-api skill.
