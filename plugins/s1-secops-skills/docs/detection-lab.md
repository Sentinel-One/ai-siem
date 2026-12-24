# Detection Lab: build SentinelOne detections that are proven to fire

Detection Lab is the `detection-lab` skill. It takes a detection engineer from an idea to a
SentinelOne custom detection that has raised a real alert on a test account, and it keeps the
evidence that shows why the rule is right. The idea can be a behaviour described in plain words, a
hunt query, a rule from detections.ai, Sigma or another library, an SDL monitor to migrate, or an
existing rule that fires too often.

This page is for people deciding whether to use it and how. The procedure the assistant follows is
`detection-lab/SKILL.md`; the details are in `detection-lab/references/`. For community content
from detections.ai, see [detections.ai to SentinelOne](detections-ai.md).

Built by Maxie Chubb, Kolin Giuliano and Prithvi Moses.

## Contents

- [Why use it](#why-use-it)
- [Principles](#principles)
- [Architecture](#architecture)
- [How it works](#how-it-works)
- [Proving a rule fires](#proving-a-rule-fires)
- [Features](#features)
- [Use cases and sample prompts](#use-cases-and-sample-prompts)
- [What you need](#what-you-need)
- [How it fits with the other skills](#how-it-fits-with-the-other-skills)
- [Where it stops](#where-it-stops)
- [How it is tested](#how-it-is-tested)
- [FAQ](#faq)
- [Related](#related)

## Why use it

A detection that has never fired is a guess. Most custom rules are written against field names
someone expected, tested by running the query once, and deployed without anyone seeing the alert
they are meant to raise. They fail in three common ways:

| How rules fail | What Detection Lab does about it |
|---|---|
| A field name the parser does not populate, so the rule can never match | Reads every field off the tenant and counts its values before anything is built. A rule whose fields were not discovered cannot be built or proven |
| A query that matches but a rule that never alerts (wrong rule type, scope, lookback or entity mapping) | Proves the alert itself: a temporary rule, tagged test events and the UAM alert they raise |
| A rule that fires on everything, so it is muted or excluded until it catches nothing | Backtests on real history, places noisy logic where it still helps, and gates every exclusion and threshold change on evidence |

It also saves time. The deterministic work (counting, linting, classifying, building payloads,
seeding events, scoring) is done by scripts, so the engineer spends their time on the judgment:
what the attacker is doing, what the benign look-alikes are, and whether the result is good enough to
ship.

## Principles

1. **AI proposes, evidence decides.** The assistant writes the logic, the ATT&CK mapping and the benign
   twins. Scripts count, lint, classify and score. A claim is reported as done only with the query
   id, tool output or alert id behind it.
2. **Discover, never assume, field names.** Every field a rule reads is read off the tenant's schema
   and shown to hold data. Starter profiles and library rules are leads, never proof.
3. **A query match is not an alert.** A rule is called proven only when a UAM alert id shows it fired
   from the positive cases, and no negative twin fired.
4. **Writes need a yes.** Nothing is created, enabled, sent or deleted on the console until the user
   agrees, and only on the account or site they name. Proof events and temporary rules go to a test
   scope, never production.
5. **Tuning needs evidence, not fewer matches.** A removed row is noise only when it is labelled
   benign. An exclusion needs a benign citation per value, scoped to the benign variant, and a
   lookback is never shorter than the measured ingestion latency plus the interval.
6. **Credit travels with the rule.** A rule from a community library keeps its title, author, link
   and licence in its description, and stays marked UNTESTED until it runs on the tenant.
7. **Reuse, do not rebuild.** Query authoring, rule API calls, long-window slicing, MITRE on alerts,
   exclusions and Detection as Code belong to the skills that already own them. Detection Lab calls
   them.
8. **Tenant data stays out of the repository.** Proof evidence lives in an ignored working folder,
   and the offline replay cache must sit outside every git repository.

## Architecture

```mermaid
flowchart LR
    U["Detection engineer"] --> C["AI assistant<br/>with the detection-lab skill"]

    subgraph Skill["detection-lab skill"]
        direction TB
        S["SKILL.md<br/>workflow L0 to L12"]
        R["references/<br/>platform facts, proof protocol,<br/>tuning gates, intake rules"]
        P["scripts/<br/>offline, stdlib only<br/>JSON in, JSON out"]
        E[("proof-runs/<br/>local evidence store")]
    end

    subgraph Peers["Skills it calls"]
        direction TB
        PQ["powerquery<br/>query body, lint rules"]
        MC["mgmt-console-api<br/>rule API, UAM"]
        SS["sdl-solutions<br/>slicing, MITRE, exclusions,<br/>Detection as Code"]
        TH["threat-hunter<br/>indicator sweeps over history"]
    end

    C --> S
    S --> R
    S --> P
    P <--> E
    S -.-> Peers

    subgraph MCP["MCP servers"]
        direction TB
        M1["s1-secops-mcp<br/>all tenant I/O"]
        M2["detections.ai MCP<br/>read only, optional"]
    end

    C --> M1
    C --> M2

    subgraph Tenant["SentinelOne tenant"]
        direction TB
        SDL[("Singularity Data Lake")]
        RULES["Custom detection rules"]
        UAM["Unified Alert Management"]
        IOC["Threat Intelligence IOC store"]
        HEC["HEC ingest"]
    end

    M1 --> SDL
    M1 --> RULES
    M1 --> UAM
    M1 --> IOC
    M1 --> HEC
```

Three design choices hold this together:

- **Scripts never touch the network.** Every script under `scripts/` is offline: it reads JSON and
  writes JSON. When a step needs the tenant, the script prints the exact queries or API calls, and
  the assistant runs them through s1-secops-mcp. That keeps every tenant call visible, subject to the MCP
  server's read-only mode and scope guard, and keeps credentials out of the skill.
- **Judgment and arithmetic are split.** The assistant does the parts that need reasoning: attacker intent,
  logic, false positives, verdicts. Scripts do the parts that must be repeatable: field gates, lint,
  rule-type classification, payloads, seeded events, timing and scoring.
- **Evidence is kept and reused.** What a stage proved (a source profile, a field check, a Diff, a
  proof score) is saved locally with hashes, so a later run reuses it only when the inputs have not
  changed, and shows a stale record as history rather than a current decision.

The tuning Diff uses the Detection Intelligence Lab engine, bundled as `assets/lab-core.html` and
run by `scripts/lab_bridge.mjs` with Node built-ins only.

## How it works

Every run moves through the same stages. Each stage records a status: EXECUTED (with a citation),
PENDING, NOT_AVAILABLE or SKIPPED (with a reason).

```mermaid
flowchart TD
    L0["L0 Intake<br/>attacker intent, draft spec,<br/>attribution kept"] --> L0b{"Many queries?"}
    L0b -- yes --> B["L0b Bulk triage<br/>dedupe, classify, route"]
    L0b -- no --> L1
    B --> L1
    L0 -.-> L0c["L0c IOC feed<br/>detections.ai indicators<br/>to the IOC store"]
    L1["L1 Coverage<br/>platform and custom rules<br/>that already cover it"] --> L2["L2 Telemetry<br/>discover fields, count values,<br/>record the field check"]
    L2 --> L3["L3 Design<br/>logic, ATT&CK, entities,<br/>benign twins"]
    L3 --> L4["L4 Rule type<br/>classifier with a reason"]
    L4 --> L5["L5 Lint and payload"]
    L5 --> L6["L6 Backtest<br/>7 to 30 days, placement"]
    L6 --> L7{"Tuning?"}
    L7 -- yes --> T["L7 Tune<br/>Diff and evidence gates"]
    L7 -- no --> L8
    T --> L8["L8 Query proof<br/>seeded positives and twins"]
    L8 --> L9["L9 Alert proof<br/>detection_prove: temporary DLTEST- rule,<br/>UAM alert, cleanup, then score"]
    L9 --> L10["L10 Review<br/>CISO, app owner, SOC analyst,<br/>SOC leader"]
    L10 --> L11["L11 Deploy<br/>on a yes, one rule at a time"]
    L11 --> L12["L12 Learn<br/>measured lessons, on approval"]
```

| Stage | What happens | What you decide |
|---|---|---|
| L0 Intake | The request is restated as attacker intent and the attacker's next step, then written as a small spec. A library rule or SDL monitor becomes a draft that keeps its attribution or its window, threshold and severity | Whether the restated intent is what you meant |
| L0b Bulk triage | Many queries are deduplicated and each is classified as a detection, discovery, baseline or enrichment query. Only detections become drafts | Nothing, unless a classification looks wrong |
| L0c IOC feed | When a detections.ai hunt package or intel report is read, its indicators are prepared for the IOC store with two monitoring rules (see [detections.ai to SentinelOne](detections-ai.md#indicators-to-the-ioc-store)) | Yes or no, and the scope |
| L1 Coverage | Platform rules, then custom rules, are checked for one that already covers the behaviour | Whether a new rule is still needed |
| L2 Telemetry | The source is found by `dataSource.name` and `serverHost`, every field the rule reads is discovered and counted, and the result is written into the spec as a field check | The field changes it lists |
| L3 Design | Logic, at most three ATT&CK techniques, entities with roles, about three benign twins per positive, known false positives, tuning knobs | The logic and the twins |
| L4 Rule type | `dl_classify.py` picks single event, correlation, scheduled, First Seen or a Hyperautomation watchdog, with a reason | Confirm or override |
| L5 Lint and payload | Zero lint errors from the shared PowerQuery linter and the spec rules, then a payload valid for the type | Nothing, unless an error remains |
| L6 Backtest | The body runs over 7 to 30 days of real data with test events excluded. The spread of matches over entities and days decides where the logic belongs: alert, tuned alert, correlation signal or investigation aid | The placement |
| L7 Tune | Only when tuning: the event-level Detection Diff, or the aggregate comparison when only grouped counts exist, then the evidence gates | Whether the change ships |
| L8 Query proof | Positives and negative twins are sent with a `dtest_run` tag and checked to land and match as designed | Approve the sends |
| L9 Alert proof | After a preflight for overlapping rules, one `detection_prove` call ([mcp-tools.md](mcp-tools.md#detection-lab-tools)) creates a temporary rule, proves the alert, then deletes the rule and reads back that it is gone | Approve the temporary rule |
| L10 Review | A packet with the verdict, every check, attribution and limitations, reviewed through four lenses | Whether it is ready |
| L11 Deploy | Create, enable, read back, one rule at a time | Where it goes |
| L12 Learn | New measured platform facts are proposed as lessons | Whether to keep them |

## Proving a rule fires

The alert proof is what sets Detection Lab apart. It runs on a test account or site that you name.

The proof is one s1-secops-mcp call, `detection_prove` ([mcp-tools.md](mcp-tools.md#detection-lab-tools)).
It is a write tool, so write mode must be on. The server runs the whole sequence from create to
cleanup, enforces the timings, and always runs the cleanup (disable, delete, read back), even when
the call is cancelled. It returns an evidence record that `dl_prove_plan.py score` turns into the verdict.

```mermaid
sequenceDiagram
    autonumber
    participant C as AI assistant and scripts
    participant M as s1-secops-mcp
    participant T as Test account
    participant A as UAM

    C->>C: dl_prove_plan.py preflight for overlapping rules and asset identifiers
    C->>C: dl_seed.py builds tagged positives and benign twins
    C->>M: detection_prove with the rule, the seed, the tag and the account
    M->>T: probe event confirms the Log Write Key lands in this scope
    M->>T: create the DLTEST-tag rule, scoped to the tag, and enable it
    M->>T: poll until Active
    M->>T: send the negatives, hold the quiet period, send the positives
    T->>A: rule matches the positive case
    M->>A: read the alert record and any collateral alerts
    M->>T: disable and delete the DLTEST rule, read back that none is left
    M-->>C: evidence record with the outcome, each case and the cleanup
    C->>C: dl_prove_plan.py score
```

For the enrichment parser route, or a client whose tool timeout is shorter than a run,
`dl_prove_plan.py plan` prints the same protocol as separate tool calls.

The temporary rule is named `DLTEST-<tag> <title>` and its body is limited to events that carry
`dtest_run = '<tag>'`, so it cannot alert on real activity. The score reads:

| Verdict | Meaning |
|---|---|
| `PROVEN` | A real UAM alert fired from the positives, every positive case alerted, no negative twin fired, the alert carries the right entities, and the test rule is gone |
| `PROVEN_WITH_LIMITATIONS` | It alerted and nothing failed, but one or more checks could not be decided. The packet names them |
| `NOT_PROVEN` | No alert arrived. The packet shows the query proof to start from |
| `FAILED` | A check failed: a negative twin fired, a positive case never alerted, or the test rule was not cleaned up |

The alert came from synthetic events, so the evidence is labelled simulated. When the tenant has no
real data for the source, the packet also says the rule is untested on real data.

How long it takes: a single event or correlation rule goes Active within about 10 minutes, and its
alert lands seconds to minutes after the positives. A scheduled rule can take up to an hour to go
Active. Single event rules do not look back, so the positives are re-sent every 10 minutes until the
first alert. Several proofs can run at once.

## Features

**Getting a use case in**

- Intake from a behaviour in plain words, a PowerQuery, detections.ai, Sigma, KQL, SPL and other
  library rules, with attribution and licence kept and the original query quoted word for word.
- SDL monitor migration: the query, window, threshold and severity carry across, and anything the
  monitor's config leaves out is asked, not assumed.
- Bulk triage of an export or hunt library: dedupe, near-duplicate detection, use classification and
  routing.
- detections.ai indicators to the IOC store, with a reputation check that holds back popular
  legitimate services, two monitoring rules and a canary proof.

**Making sure it can work on this tenant**

- Existing-coverage check across platform and custom rules.
- Field gate: the payload and proof plan refuse a spec whose fields were not discovered and counted
  on the tenant, or whose rule changed since the check.
- Source discovery by `dataSource.name` and `serverHost`, source profiling (attribution, event
  variants, ingestion latency) and overlap measurement when a source arrives as two feeds.
- Reusable source profiles and a telemetry registry, with starter templates that are leads only.

**Building it right**

- Rule-type classifier with a reason, across single event, correlation, scheduled, First Seen and
  Hyperautomation watchdogs. A query with nothing to alert on is routed to a hunt or dashboard.
- ATT&CK mapping (at most three techniques), entities with roles, and benign twins for every
  positive.
- The shared PowerQuery linter plus spec rules, and payloads valid per rule type.
- Backtest and placement advice from the spread of matches over entities and days.
- Offline replay: cache each day once, check parity with one tenant run, then sweep thresholds and
  logic as often as needed. Correlation and First Seen rules replay too.

**Proving and tuning it**

- Query proof and alert proof with seeded events, one real endpoint per case when an endpoint table
  is given, and a scored verdict.
- Detection Diff on event-level results (a lost required positive blocks the change), an
  aggregate-only comparison for grouped counts, and native alert noise judged on analyst verdicts.
- Tuning gates for exclusions, lookbacks, thresholds and promotions.
- Review packet for a CISO, an application owner, a principal SOC analyst and a SOC leader.

**Wider engineering work**

- Query library rationalization in batches, with a checkpointed ledger and reviewed classifications.
- Enrichment specs (identity, devices, data sensitivity, destinations, baselines, investigation
  context, threat intelligence, travel) with a native-support matrix.
- Investigation-aware planning across 11 investigation types, with expansion only on executed
  evidence.

## Use cases and sample prompts

Say what you want in your own words and name the test account or site, because the skill asks before
it writes anything.

**A new detection from a behaviour**

- "Write a detection for rundll32 dumping LSASS through comsvcs.dll and prove it fires on test
  account `<account id>`."
- "Alert when someone deletes shadow copies with vssadmin or wmic."
- "I want to know when a service account logs on interactively."
- "Alert when Defender is disabled and then the Security log is cleared on the same host."
- "Create a First Seen rule for a new country per user sign-in."
- "Make a detection for LSASS memory access with MITRE mapping and entities, so an analyst can triage
  it fast."

**A hunt that should become an alert**

- "This PowerQuery finds what I want. Turn it into an alert: `<paste the query>`."
- "Which rule type should this be, and why?"
- "Is a scheduled PowerQuery rule or a single-event rule better for 10 failed MFA pushes in 5
  minutes?"
- "Lint my rule body before I deploy it."

**Community and library content**

- "Find a detections.ai rule for Defender tampering, pick the best one for our data and build it."
- "Here is a Sigma rule, make it a SentinelOne detection: `<paste the YAML>`."
- "Convert this KQL query to a custom detection and tell me what you had to change."
- "Convert this Splunk security-content rule to a SentinelOne detection and prove it fires:
  `<paste the YAML>`."
- "Put the indicators from the detections.ai hunt pack for `<CVE>` in our IOC store and alert on any
  match."

**Migrating SDL monitors**

- "Review our monitors and tell me which can become detection rules, and what each one needs."
- "Migrate SDL monitor `<monitor label>` to a detection rule and prove it fires on the test account."

**A library or export to rationalize**

- "Here are 40 PowerQueries from our hunt library. Dedupe them and tell me which should be
  detections."
- "Which of these queries are discovery queries rather than rules?"

**Sources**

- "Which sources does this tenant ingest, including any found only by serverHost?"
- "Profile the Okta source: attribution coverage, event variants and ingestion latency."
- "Our sign-in logs arrive through two feeds. How much do they overlap, and which do our queries
  select?"

**Enrichment for alerts and investigations**

- "What context does a departing-employee investigation need, and which parts are native, set up or
  missing on our tenant?"
- "Show the enrichment matrix: identity, devices, data sensitivity, destinations, baselines and
  travel."
- "Enrich this sensitive Google Workspace download alert with who, which device, how sensitive and
  where it went."

**Proving existing rules**

- "Prove rule `<rule id>` fires on the test account."
- "Prove all four golden detections on account `<account id>` and give me the scores."

**Tuning with evidence**

- "This rule is too noisy. Tune it and show me what the change removes."
- "Is it safe to exclude `<app name>` from this rule? Show me the evidence."
- "Can we shorten this rule's lookback to 5 minutes?"
- "How noisy is the native alert `<alert name>`, and would excluding `<asset>` hide anything real?"
- "Too noisy to alert on: where should this logic live to help investigations?"
- "Cache 30 days of this rule's source and sweep the threshold from 100 to 500 offline."

**Review and deploy**

- "Write up the packet for this detection for the SOC lead."
- "Deploy it to site `<site name>`."

**Without write access**

- "Build the rule but don't write to the console." You get the payload and the packet as local files
  to import yourself.

## What you need

| Item | Why |
|---|---|
| The s1-secops-skills plugin and s1-secops-mcp | Detection Lab runs inside the plugin and reaches the tenant through the MCP server. See [installation](installation.md) |
| Write mode on s1-secops-mcp | Proof, IOC pushes and deploys write to the console. Without write you can still design, lint, build and backtest. See [read-only](read-only.md) |
| A SentinelOne test account or site | Proof events look like real EDR, Windows, identity or firewall events, so every rule, dashboard and automation on that scope can see them |
| A console API token with rule and alert rights on that scope | Creates, enables and deletes rules, and reads alerts. See [credentials](credentials.md) |
| An SDL Log Write Key minted for the test scope | Sends the seeded proof events through HEC |
| A token minted at one account or site with Threat Intelligence rights | Only for IOC pushes: the IOC API refuses a token whose user spans several accounts |
| Python 3.9 or later, and Node 24 or later for the Diff | The offline scripts use the standard library only |
| The detections.ai MCP (optional) | For community detections, hunt packages and indicators. See [connecting optional tools](connect-optional-tools.md#detectionsai-mcp-recommended-for-threat-hunting) |

Run a first check in a new session:

- "Which SentinelOne account and site does my token see, and is s1-secops-mcp in read-only mode?"
- "Run a PowerQuery that counts events by `dataSource.name` over the last hour."

## How it fits with the other skills

Detection Lab owns one rule's journey from idea to proven alert. The skills around it own the
building blocks and the fleet-wide jobs.

| Job | Owner |
|---|---|
| Writing or debugging a PowerQuery on its own | `powerquery` |
| Designing, proving or tuning one rule end to end | `detection-lab` |
| Rule API shapes, listing rules, UAM alert reads and writes | `mgmt-console-api` |
| Testing detections across a library: real-telemetry tests, A/B and shadow mode, regression | sdl-solutions detection testing |
| Deploying rules from Git | sdl-solutions Detection as Code |
| Standing exclusions across rules, and queue-wide alert noise | sdl-solutions detection exclusions and alert noise reduction |
| MITRE ATT&CK on alerts from custom rules | sdl-solutions custom detections with MITRE mapping |
| A source going silent | sdl-solutions ingest health monitoring |
| Sweeping a threat's indicators across history | `threat-hunter` |
| Working an alert or case | `soc-investigator` |

## Where it stops

- It proves a rule on seeded events. A proof shows the rule logic, scope and alerting work; real
  attacker telemetry on your tenant is reported separately when it exists.
- It deploys one rule at a time, after a yes. Fleet rollouts and Git-managed libraries go through
  Detection as Code.
- It never writes back to detections.ai or any other library.
- Platform facts it has not measured are listed as open questions in
  `detection-lab/references/platform-facts.md`. When a run needs one, it probes it with a draft rule
  and deletes the rule.

## How it is tested

| Suite | Size |
|---|---|
| Python unit tests (`python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'`) | 874 tests |
| Node tests for the Diff bridge (`node --test detection-lab/tests/`) | 12 tests |
| Behaviour evals (`detection-lab/evals/evals.json`, run by the maintainer tool `tools/run_evals.py`, not shipped in this repository) | 7 cases |
| Trigger prompts (`detection-lab/evals/triggers.json`) | 40 prompts |
| Golden detections (`detection-lab/assets/golden/`) | 4, one per rule type: single event, scheduled, correlation, First Seen |

All of them run offline in CI. The proof protocol itself was exercised live on a SentinelOne test
account: see the worked example in [detections.ai to SentinelOne](detections-ai.md#example-1-a-community-detection-to-a-proven-rule).

## FAQ

### Why not just run the query and deploy it?

Because a query that returns rows says nothing about whether the rule raises an alert. Scope, rule
type, lookback and entity mapping all sit between the two. Detection Lab proves the alert.

### Does a proof put fake data in my console?

Yes, on the test scope you name, and only there. Every event carries `dtest_run='<tag>'`, the
temporary rule is limited to that tag, and backtests exclude tagged events with
`!(dtest_run = *)`. The temporary rule is deleted and read back at the end of every run.

### What if my tenant has no data for the rule's source?

The skill can still build and prove the rule on seeded events, but the field gate shows which fields
are missing and the packet marks the rule untested on real data.

### Can it change anything without asking?

No. Every write (a rule, an event send, an IOC push, a deploy) is listed in an approval question
first, and goes only to the account or site you name. With s1-secops-mcp in read-only mode, the skill
hands over the payload and packet as files instead.

### Where does the evidence go?

Into a local working folder, `proof-runs/`, which is ignored by git. Nothing from the tenant is
written into the skill or the repository.

## Related

- [detections.ai to SentinelOne](detections-ai.md): community detections, hunt packages and
  indicators, with worked examples
- [Detection rule types](detection-rule-types.md) and [detection asset binding](detection-asset-binding.md)
- [Detection testing](solutions/detection-testing.md) and [Detection as Code](solutions/detection-as-code.md)
- [Threat Hunter](threat-hunter.md)
- `detection-lab/SKILL.md` and `detection-lab/references/`
