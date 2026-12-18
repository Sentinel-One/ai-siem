# detections.ai to SentinelOne: detections, hunts and indicators, proven on your data

detections.ai publishes community detections, hunt packages for newly disclosed CVEs and active
campaigns, and intel reports that carry the indicators researchers published for each threat. It
writes detections in S1QL for the SentinelOne Singularity Platform, and S Ventures, SentinelOne's
venture fund, has invested in it: [S Ventures' investment in detections.ai](https://www.sentinelone.com/s-ventures/blog/s-ventures-investment-in-detections-ai/).

This page shows how that content becomes working SentinelOne coverage: a custom detection that has
raised a real alert, hunts compiled against your tenant's fields, and indicators in the IOC store
with rules that alert on a match. Every piece is checked against the data sources your tenant
actually carries before anything is built.

## Contents

- [What each kind of content becomes](#what-each-kind-of-content-becomes)
- [How it flows](#how-it-flows)
- [Connect detections.ai](#connect-detectionsai)
- [Fit to your data, by field](#fit-to-your-data-by-field)
- [Example 1: a community detection to a proven rule](#example-1-a-community-detection-to-a-proven-rule)
- [Example 2: an intel report's indicators to the IOC store](#example-2-an-intel-reports-indicators-to-the-ioc-store)
- [Example 3: a hunt package as a threat hunt](#example-3-a-hunt-package-as-a-threat-hunt)
- [Indicators to the IOC store](#indicators-to-the-ioc-store)
- [Sample prompts](#sample-prompts)
- [What stays where](#what-stays-where)
- [Troubleshooting](#troubleshooting)

## What each kind of content becomes

| detections.ai content | What it becomes in SentinelOne | Skill |
|---|---|---|
| Detection (S1QL, Sigma, KQL, SPL and others) | A custom detection rule, adapted to your fields, proven by a UAM alert on a test account, deployed on your yes | [Detection Lab](detection-lab.md) |
| Hunt package (hypotheses, ordered playbook steps, detections) | Hunts compiled against your sources, with steps your logs cannot answer reported as blind spots. Its detections can go through Detection Lab | [Threat Hunter](threat-hunter.md) |
| Intel report indicators (IPs, domains, URLs, hashes) | IOC store entries with `source: detections.ai`, two rules that alert on a match, and a canary proof on a test scope | Detection Lab, stage L0c |
| The same indicators, looked for in the past | A sweep across every source that carries IPs, domains, URLs or hashes, each match decided with VirusTotal and Shodan | Threat Hunter |

The IOC store matches from the moment an indicator becomes active; it does not search history. Ask
for both when a threat is new: indicators in the store for what happens next, and a sweep for what
already happened.

## How it flows

```mermaid
flowchart LR
    subgraph DAI["detections.ai, read only"]
        D["Detections"]
        H["Hunt packages"]
        I["Intel reports<br/>indicators"]
    end

    subgraph Fit["Fit check on your tenant"]
        F["Discover sources and fields,<br/>count values per field"]
    end

    D --> F
    H --> F
    I --> X["dl_iocs.py extract<br/>keep, drop with reasons"]
    X --> RP["Reputation check<br/>hold popular legitimate services"]

    F --> DL["Detection Lab<br/>design, backtest, prove"]
    F --> TH["Threat Hunter<br/>compiled hunts"]
    RP --> IOC["IOC store<br/>plus two monitoring rules"]
    RP --> SW["Threat Hunter<br/>history sweep"]

    DL --> R1["Proven custom detection"]
    TH --> R2["Hunt findings and blind spots"]
    IOC --> R3["Alert on any future match"]
    SW --> R4["Past matches, enriched"]
```

Nothing is written back to detections.ai. Every write to SentinelOne (a rule, an event send, an IOC
push) is listed in one approval question first and goes only to the account or site you name.

## Connect detections.ai

Add the detections.ai MCP server as described in
[connecting optional tools](connect-optional-tools.md#detectionsai-mcp-recommended-for-threat-hunting).
You sign in with your detections.ai account; no key is stored on your machine. Then check it in a new
session:

- "List my detections.ai workspaces." You should see your personal workspace, any Teams and
  Community.

For the build and proof steps you also need s1-secops-mcp in write mode, a test account or site, and
an SDL Log Write Key for it. The full list is in [Detection Lab: what you need](detection-lab.md#what-you-need).

## Fit to your data, by field

A community rule's labels say what its author ran it on, not what your tenant carries. Fit is
decided by the fields the rule's body reads:

1. The rule's body is parsed for every field it reads.
2. Each field is looked up in the tenant's schema (the project schema cache, or live discovery for a
   source missing from it).
3. One count per field shows it holds values, and a combined count shows the fields occur together.
4. The result is written into the rule's spec as a field check. The payload and proof plan refuse a
   rule without one.

When a field has no equivalent on your tenant, the gap becomes a written limitation, never a silent
change. When the source the label names is absent but another source carries the same fields, the
rule moves to that source.

## Example 1: a community detection to a proven rule

This run used a rule from the detections.ai Hunt Packages workspace, "ClickFix PowerShell/cmd
Download Activity via Curl", and a SentinelOne test account. Only counts and outcomes are shown.

The prompt:

> Take the detections.ai ClickFix curl download rule, adapt it to our fields and prove it fires on
> test account `<account id>`.

| Stage | What happened |
|---|---|
| Intake | `dl_intake.py record` kept the title, author, link and the original query word for word. The record states no licence, so the packet says not to share the rule outside the team |
| Fit | The rule's label named the Windows Security event log, but its body reads SentinelOne EDR process fields. Fit was judged by the fields, so the rule was anchored on the SentinelOne EDR source |
| Field check | All five fields the rule reads were in the schema and populated. Over 24 hours the test account held 36,054 process events carrying the command line, process name and user together |
| Design and type | ATT&CK T1059.001 and T1105, host and user entities, and three negative twins: a curl download from an internal repository, a `curl --version` check, and a browser opening the same file name. The classifier picked a single event rule |
| Lint and payload | Zero errors and two warnings, both reviewed |
| Seed guard | A first draft of one negative used a real public IP. The seed guard refused it, because seeded events may carry only documentation or private addresses, and the twin was rewritten |
| Alert proof | The temporary `DLTEST-` rule went Active about 3 minutes after it was created. The four tagged events were sent, and one UAM alert arrived 24 seconds later |
| Checks | The alert named the positive case's host and user. No negative twin alerted. The alert's analytic uid matched the rule. The rule was deleted and a read-back found no `DLTEST-` rule left |
| Verdict | `PROVEN_WITH_LIMITATIONS`: the proof used synthetic hosts rather than real endpoints from the endpoint table, so device binding and context columns were not judged |

To reach `PROVEN`, run the proof with an endpoint table ("prove it on real endpoints from the test
account"), so each case lands on an enrolled endpoint and the alert's device binding can be checked.

## Example 2: an intel report's indicators to the IOC store

The ClickFix rule in Example 1 cites a detections.ai intel report on lookalike domains that imitate AI
brands. That report's indicators went to the IOC store on a test account.

The prompt:

> Put the indicators from the detections.ai report this rule cites in our IOC store on test account
> `<account id>` so we are alerted on any match, and prove the alert works.

| Stage | What happened |
|---|---|
| Extract | `dl_iocs.py extract` kept 55 indicators (51 domains, 1 IPv4, 3 SHA-256) and dropped 1: a file name, which would match every legitimate copy of a file with that name |
| Reputation | All 55 were looked up in VirusTotal and all were found. `dl_iocs.py reputation` held back 1: the real AI service the report names next to its lookalikes, with no malicious or suspicious verdict and a popularity rank of 1,814. The other 54 were kept. Verdicts on the lookalikes varied widely (one had 18 malicious verdicts, another 1), so a low count does not clear a lookalike. One SHA-256 had never been scanned by any engine: it was kept and listed as unanalysed, because unknown is not clean |
| Ask and push | The push went to the test account with the run's label: 10 of the kept indicators (7 domains, 2 SHA-256, 1 IPv4) and a `DLTEST-` canary domain. A full run pushes every kept indicator in batches |
| Verify | The read-back found all 11: 11 planned, 11 present, 0 missing |
| Prove | OCSF DNS events naming the canary were sent through HEC. The first match came 42.7 minutes after the upload, and the existing "detections.ai IOC match in third-party logs" rule raised a UAM alert 5 to 6 seconds after each match. Of three events sent 1, 25 and 33 minutes after the upload, two matched |
| Clean up | The canary and the 10 indicators were deleted (12 affected, counting a second canary used to check the timing) and the read-back showed none left. The monitoring rules stayed: they were there before the run |

## Example 3: a hunt package as a threat hunt

The prompt:

> Hunt for the ClickFix campaign from the detections.ai hunt package across our data, and tell me
> which playbook steps we cannot answer.

Threat Hunter maps each playbook step to its own hunts, compiles them against the fields of every
source that can answer them, runs them, and reports a step whose logs the tenant does not collect as a
blind spot rather than as "nothing found". It also sweeps the package's indicators across history.
How it works: [Threat Hunter](threat-hunter.md).

## Indicators to the IOC store

A match in the IOC store writes an event; it does not raise an alert by itself. So the push comes
with two rules that turn a match into an alert, one for endpoints and one for third-party logs.

```mermaid
sequenceDiagram
    autonumber
    participant C as Claude and dl_iocs.py
    participant V as VirusTotal
    participant M as s1-secops-mcp
    participant S as IOC store
    participant A as UAM

    C->>C: extract: keep, drop with reasons
    C->>V: look up each kept indicator
    C->>C: reputation: hold popular legitimate services
    C->>M: read what the scope already holds
    C->>C: payload: only new or changed indicators
    Note over C: one approval question: scope, counts, rules, canary
    C->>M: push with source detections.ai
    M->>S: indicators stored with expiry per type
    C->>M: read back and verify, missing must be empty
    C->>M: create or reuse the two monitoring rules
    C->>M: test scope only: canary indicator and OCSF events
    S->>A: match raises an alert
    C->>M: delete the canary
```

| Stage | What it does | What you check |
|---|---|---|
| Extract | Keeps IPv4, IPv6, domains, URLs, MD5, SHA-1 and SHA-256, and adds each payload URL's host as its own indicator. Drops file names, SHA-512, reference links, shared infrastructure (public resolvers, the bare root of a file-sharing or tunnelling service) and private or reserved values, each with a reason | The counts and the drop list. Say "keep `<value>`" if a dropped host really is the attacker's |
| Reputation | Holds an indicator with no malicious or suspicious verdict and a popularity rank inside the top 100,000. Indicators that were not looked up stay in, and are listed | The held list. Say "keep `<value>`" to push one anyway |
| Compare | Reads what the scope already holds from detections.ai, so a re-run adds only what is new | Nothing |
| Sources | Lists which third-party sources can match: a log event is matched when it is OCSF, with `dataSource.category` security and a `metadata.version` value | Any source you expected that cannot match |
| Ask | One question: the scope, counts by type, how many already exist, the two rules, and on a test scope the canary | Yes, and the scope |
| Push | Posts the indicators with `source: detections.ai`, the report id and link, and an expiry per type (IPs 14 days, domains and URLs 90, hashes 180) | Nothing |
| Verify | Reads every indicator back and names any that is missing | That nothing is missing |
| Monitor | Creates the endpoint and third-party-log match rules once per scope, or reuses them, and reads them back Active | Nothing. The pair covers every detections.ai indicator, now and later |
| Prove | On a test scope only: adds a `DLTEST-` canary domain, sends OCSF DNS events that name it, waits for the match and the alert, then deletes the canary | The alert |

New indicators can take up to 25 minutes to become active (console guide), and on a test account the
first match came 28 to 43 minutes after upload, so plan on about an hour for the canary proof. A match is a lead, not a verdict: check the indicator's reputation and the surrounding activity
before you call it. Re-run the same prompt to refresh indicators before they expire; an existing
indicator is updated in place, not duplicated.

The IOC API refuses a token whose user spans several accounts (HTTP 403, code 4030010). Mint a token
at the one account or site with Threat Intelligence rights and use it for the push.

## Sample prompts

**Find and choose**

- "Search detections.ai for impossible-travel rules for Entra ID and tell me which ones our data can
  support."
- "Show me the three best detections.ai rules for Defender tampering and why you would pick each."
- "Pull detections for LSASS credential dumping from detections.ai and turn the best one into a
  SentinelOne rule."
- "Which detections.ai detections for `<CVE>` can run on our sources, and which cannot?"

**Build and prove**

- "Take detections.ai rule `<detection id or link>`, adapt it to our fields and prove it fires on
  test account `<account id>`."
- "Build this detections.ai Sigma rule, and tell me if it can ever match as written."
- "Build the rule from detections.ai rule `<id>` but don't write to the console." You get the payload
  and packet as files.

**Hunt**

- "Hunt for `<campaign>` using the detections.ai hunt package and report the blind spots."
- "Sweep the indicators from the detections.ai report on `<CVE>` over the last 30 days."

**Indicators**

- "Put the indicators from the detections.ai hunt pack for `<CVE or campaign>` in our IOC store on
  account `<account id>`."
- "Push the indicators from the detections.ai intel report on `<campaign>` to the IOC store on
  account `<account id>`, and prove a match raises an alert on test site `<site id>`." Plan on
  about an hour: in testing the first match arrived 28 to 43 minutes after the upload.
- "Which detections.ai indicators are already in our IOC store?"
- "Refresh the detections.ai indicators we pushed last month before they expire."
- "Show me what you dropped or held from the indicator list and why."
- "Build detections for `<CVE>` from detections.ai but leave the IOC store alone."

**All of it at once**

- "`<CVE>` is in the news. Get the detections.ai hunt package, hunt for it across our data, put its
  indicators in the IOC store on account `<account id>`, and build and prove its detections on test
  account `<test account id>`."

## What stays where

- Community rules keep their credit: the rule description ends with the source title, author, link
  and licence.
- Indicators carry `source: detections.ai`, the report id as `externalId` and the report link in the
  description, so each one traces back to the report that named it.
- Proof events carry `dtest_run='<tag>'`, temporary rules are named `DLTEST-<tag> <title>`, and both
  are cleaned up at the end of the run. The `DLTEST-` canary expires in a day and is deleted after
  the proof.
- Proof evidence goes into an ignored local folder, `proof-runs/`, never into a repository.
- Only public indicators are sent to detections.ai, VirusTotal or Shodan. Tenant data is not.

## Troubleshooting

| Symptom | What to do |
|---|---|
| detections.ai tools are missing or fail to connect | Re-add the server and sign in again: [connecting optional tools](connect-optional-tools.md#detectionsai-mcp-recommended-for-threat-hunting) |
| A write returns "s1-secops-mcp is in read-only mode (S1_READ_ONLY)" | Enable write as described in [read-only](read-only.md) and start a new session. The skill does not change your config for you |
| `hec_ingest` returns 400 or 403 | `S1_HEC_TOKEN` must be an SDL Log Write Key, and it writes only to the account or site it was minted for |
| `E_FIELDS_UNDISCOVERED`, `E_FIELDS_ASSUMED` or `E_FIELDCHECK_STALE` | The rule's fields were not read off the tenant, came from a typed list, or the rule changed since the check. Ask "discover the fields for this rule and rerun the field check" |
| `E_FIELDS_NO_DATA` | A field the rule reads exists but holds no values on your tenant, so the rule could never fire. Pick a populated field, or record the source as not ingested |
| `NOT_PROVEN` with a matching query proof | Usually the rule's scope and the events disagree: a site-scoped rule needs events that carry `site.id`, so plan the proof with the site |
| IOC push returns 403 with code 4030010 | Use a token minted at a single account or site with Threat Intelligence rights |
| `W_IOC_TRUNCATED` from the extract | detections.ai returns at most 100 indicators per report. Ask the skill to read the report's knowledge sources for the rest, or accept a partial list |
| No match alert from the canary after an hour | Check both monitoring rules read Active, that the canary event has `metadata.version` and `dataSource.category` security, and that an event was sent at least 25 minutes after the upload |
| A third-party source never matches | Its events are not OCSF. Ask "which of my sources can match IOCs" and fix the parser |
| A `DLTEST-` rule is left after a stopped run | Ask "delete every DLTEST rule on account `<account id>` and read it back" |
