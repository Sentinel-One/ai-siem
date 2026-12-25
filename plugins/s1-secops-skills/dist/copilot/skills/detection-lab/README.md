# detection-lab

Design, build and prove SentinelOne custom detections. The skill takes an idea (a behaviour, a hunt
query, a detections.ai or Sigma rule, an SDL monitor, a rule to tune) to a rule that has raised a
real UAM alert on a test account, and keeps the evidence that shows why the rule is right.

Built by Maxie Chubb, Kolin Giuliano and Prithvi Moses.

Human guides live in `docs/` in the source repo (not shipped in the plugin):

- `docs/detection-lab.md` (source repo): principles, architecture, how it works, features, use
  cases and sample prompts
- `docs/detections-ai.md` (source repo): detections.ai detections, hunt packages and indicators
  into SentinelOne, with worked examples

The procedure the agent follows is [`SKILL.md`](SKILL.md).

## What is here

| Path | Contents |
|---|---|
| `SKILL.md` | The workflow (L0 to L12), the commands and the hard rules |
| `references/` | Platform facts (measured and dated), rule types, the proof protocol, intake, the IOC feed, tuning gates, source discovery, evidence reuse, review |
| `scripts/` | Offline, deterministic helpers: Python standard library, plus `lab_bridge.mjs` (Node built-ins only). No script makes a network call: tenant I/O goes through s1-secops-mcp |
| `assets/golden/` | Four reference detections (single event, scheduled, correlation, First Seen) with synthetic proof cases |
| `assets/lab-core.html` | The Detection Intelligence Lab engine that `lab_bridge.mjs` runs for the Detection Diff |
| `assets/source-profiles/`, `enrichment-specs.json`, `investigation-types.json` | Starter source profiles (leads only), enrichment specs and investigation types |
| `evals/` | Behaviour cases and trigger prompts in the s1-secops-skills eval schema (source repo, not shipped in the plugin) |
| `tests/` | Unit tests for the scripts and the Diff bridge (source repo, not shipped in the plugin) |

## Run the tests

From the repository root:

```bash
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
```

```bash
node --test detection-lab/tests/
```

## Data

Everything in this folder is synthetic: principals are `dl-<tag>-...@example.com`, IPs come from the
documentation ranges, and there are no tenant, console, site or customer names. Proof runs write
their evidence into an ignored working folder (`proof-runs/`), never into the repository.
