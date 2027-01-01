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

The 65 behaviour hunts by theme:

| Theme | Catches |
|---|---|
| Agent and model traffic | An AI agent CLI driving attack tools, servers calling model APIs, agent page readers, probes for AI assistant and MCP config files |
| Model access hijacking (LLMjacking) | Bedrock models listed then invoked by one identity, invalid-request access tests, model access enabled through the API, identities invoking models for the first time, invocation logging or guardrails deleted, Azure OpenAI and AI Services keys listed |
| Local models | Model servers (Ollama, llama.cpp, llamafile, vLLM, text-generation-inference) starting on a host, and model weights (GGUF files, Ollama model blobs) written to disk |
| Web probing and exploitation | Exploit and SSRF probes, path and config sweeps, bursts of tool user agents from one address, scripts written into web folders, web and database services starting tools |
| Credential and secret harvesting | Password sprays at machine speed, Kerberos enumeration, cloud secret and Key Vault reads, Terraform state reads, secret file searches |
| Cloud reconnaissance and access | Permission mapping, DryRun and access-denied sweeps, scripted Graph bursts, new application credentials or roles, instance access changes, remote run commands, deleted diagnostic settings |
| Host persistence and movement | SSH key and boot script persistence, memory-only or kernel-worker lookalike processes, network logon fan-out, remote process listing bursts |
| Command and control | Request-collection and callback services, transfer tools calling tunnels, AdaptixC2, VShell and FRP or NPS tunnels |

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
fingerprints, and YARA file content. The hunts carry the markers those rules start from. Three
upstream details are not carried:

- **The caller's identity type.** The upstream Bedrock rules keep only IAM user keys and instance role
  sessions; no field role carries the identity type, so the `ag_bhv_bedrock_*` hunts match every
  caller and name the key type in their noise note. The list-then-invoke hunt keeps the order but not
  the 15-minute bound.
- **A web client that reads the answers like an AI agent.** It needs page assets missing from a
  burst, Referer headers on followed links and the pauses between requests.
- **The web tripwire that names the model and harness.** It needs a decoy area planted on your site,
  and reads the declared model and the way leaked tokens come back from query strings.

For the rest, deploy the upstream rules as detections (SentinelOne PowerQuery and Sigma are both
published) with the mgmt-console-api skill.
