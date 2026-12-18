## secops-mcps image 1.7.3

Image **1.7.3** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.3, with plugin `s1-secops-skills` 1.4.13. This release adds a tenth skill,
**detection-lab**, which builds one custom detection from the tenant's real fields and proves it
fires with a real alert before it goes live. It also adds threat-hunter hunts for LLMjacking and for
model servers started on endpoints, and sharpens PowerQuery lint: it now catches a quoted field name
inside `any()` or `all()` before the query runs, and it no longer warns about escaped quotes, text
inside a comment, or Windows variables such as `%TEMP%`.

### New skill: detection-lab

Built by Maxie Chubb, Kolin Giuliano and Prithvi Moses.

- **From idea to proven rule.** Start from a behaviour, a hunt, a PowerQuery or a bulk set of them,
  a detections.ai, Sigma or Splunk security-content rule, or an SDL monitor to migrate. The skill
  reads every field off the tenant before writing the rule, picks the rule type with a reason, maps
  ATT&CK, writes a benign twin for every positive, lints the body and builds a payload valid for
  its type.
- **Proof that it fires.** On a test scope it creates a temporary `DLTEST-` rule, sends tagged
  events, waits for a real UAM alert for every positive and none for the negatives, deletes the rule,
  reads back that it is gone, and scores the run.
- **Placement and tuning on evidence.** A backtest over real data says whether the rule belongs as
  an alert, a tuned alert, a correlation signal or an investigation aid. Tuning is gated on analyst
  verdicts, kept positives and measured latency.
- **detections.ai indicators to the IOC store.** Indicators from a report are extracted, checked
  for reputation (popular, clean domains are held back), pushed after a yes, and read back.
- **Fits with the other skills.** powerquery, threat-hunter, mgmt-console-api and sdl-solutions now
  hand single-rule work to detection-lab, and detection-lab hands library-wide testing, standing
  exclusions and MITRE mapping on existing rules to sdl-solutions.

### Documentation

- **[Detection lab](../detection-lab.md):** principles, architecture, how it works, features, use
  cases and sample prompts.
- **[detections.ai to SentinelOne](../detections-ai.md):** what each detections.ai content type
  becomes, with worked examples for a rule, a set of indicators and a hunt package.
- **Diagrams:** the architecture, getting-started, solution, Hyperautomation and Purple AI
  diagrams are now Mermaid, so they render on GitHub and stay editable as text.

### Threat hunting

- **LLMjacking on Amazon Bedrock.** New hunts for the pattern of a stolen key being put to work: a
  model listing followed by an invocation from the same identity, a deliberately invalid model call
  used to test a key, model access enabled through the API, the first invocation by an identity, and
  model invocation logging or a guardrail being deleted.
- **Azure OpenAI and Azure AI Services keys listed.** A key listing on a Cognitive Services
  account is how a key is taken for use elsewhere.
- **Model servers on endpoints.** A local model server starting (Ollama, llama.cpp, llamafile,
  vLLM, Text Generation Inference) and model weight files being written to disk.
- **Library size.** The hunt library now holds 410 hunts, 65 of them behaviour hunts. Each new hunt
  was run on a lab tenant against a matching event and a harmless lookalike: every hunt found its
  event and none matched its lookalike.

### PowerQuery lint

- **Quoted names inside `any()` and `all()`.** The field list takes bare names, and a quoted name
  is rejected with `Expected ")"`. Lint now refuses it before the query is sent and shows the form
  that runs: for a name with a space, leave it unquoted and escape the space
  (`any(actor.email, Source\ User) contains 'x'`).
- **Fewer warnings that need no fix.** An escaped quote (`\"` or `\'`) is no longer reported as a
  single backslash, and text inside a `//` comment is no longer checked as part of the query. A
  template placeholder note now needs an upper-case `%NAME%` or a `<NAME>`: Windows variables
  (`%TEMP%`, `%SystemRoot%`, `%AppData%`) and literal text such as `%s%` or `%C0%` no longer
  raise it, while `%HOSTNAME%` and `<APP_NAME>` still do.
- **Checked on the full corpus.** On the 4,319-query test corpus, the only changes are the new
  error and the warnings that no longer appear. The rejection was reproduced on a live tenant, and
  live regression cases run the quoted form next to the forms that run. The Python and MCP engines
  still return identical findings. On the 9,625 queries across the skills and detection libraries,
  the placeholder change removes the note from 81 queries and changes nothing else.

### Skills (plugin 1.4.13)

- **threat-hunter:** the hunts above, with the agentic frameworks reference updated to match.
- **powerquery:** the `any()` and `all()` reference covers the field list and names with spaces;
  `pq_lint.py` 1.2.3 carries the lint changes above.
- **sdl-solutions:** in a Custom Detection rule, an exclusion lookup by CIDR or wildcard goes after
  the first `| group`, keyed on a grouped field. The exclusions reference and its example rule show
  that placement.
- **sdl-dashboard:** the escaped array form (`field\[0\]`) returns values where the field is
  flattened and empty where it is not, the same as the `[*]` form.
- **detection-lab:** new, described above.

### Security

- **Base image unchanged:** the same distroless Node 24 build as 1.7.2.
- **Scan result:** Docker Scout, 2026-12-18: 12 packages, 0 critical, 0 high, 0 medium and 7 low (older disputed glibc entries with no fix). Trivy finds no fixable HIGH or CRITICAL.

### Upgrade

Install the 1.7.3 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.3   # add --read-write if you use write access
```

Install plugin 1.4.13 from this release, then quit and reopen Claude Desktop. If you already have
plugin 1.4.13, install it again: its skills are updated in this release. Details, including
Windows: [upgrading.md](../upgrading.md#172-to-173-plugin-1413).
