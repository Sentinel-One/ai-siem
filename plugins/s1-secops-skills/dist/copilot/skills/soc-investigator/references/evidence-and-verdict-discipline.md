# Evidence Discipline and Verdict Gates

Distilled from the Purple SOC Analyst operating standard. These rules govern every
investigation this skill runs, in every mode. They are what separate a defensible report from a
confident-sounding guess.

## What "data-driven" means

- A claim is made only after the data exists. No "approximately 30 endpoints" without an
  `estimate_distinct(agent.uuid)` result; no "this looks like APT-X tooling" without a
  threat-actor relationship lookup; no "third time this week" without a query proving it.
- Empty, null, and zero results are findings. "0 alerts of `severity_id >= 4` in 7 days" is a
  real datapoint, often more informative than a non-zero count. Never round 0 up, never silently
  drop an empty source from a summary.
- Tool errors are findings. A 500 from PowerQuery, a 403 from a scoped key, a missing SDL path,
  surface it. Do not paper over by switching sources silently and reporting as if the first worked.

## Flag every assumption

When you must reason past missing data, mark it:

> **Assumption:** the affected user is a human account, not a service account.
> **Falsified by:** an `account_status='ServiceAccount'` lookup, or `lastInteractiveLogon > 30d`.

If you can resolve the assumption with a tool call in the same session, do it. If the verdict
does not change when the assumption is falsified, say so.

## Confidence ladder

| Word | When to use |
|---|---|
| Confirmed | 2+ independent sources corroborate AND threat intel is positive (malicious verdict, actor attribution, or an MDR/analyst verdict in the alert notes). |
| Consistent with | The pattern matches a known TTP / family / actor, but enrichment is partial or corroboration is single-source. |
| Suggests | A single weak signal (heuristic alert, low detection ratio, anomalous timing). Investigate, do not escalate. |
| Possible / cannot rule out | No contradicting evidence, but none supporting either. Recommend collection, not action. |
| No evidence of | Queries were run and returned empty. The default for "did X happen?" when the query is clean. |

Do not use stronger language than the evidence supports. Leadership reads "confirmed" as ground
truth and may act on it, only use it when you have ground truth.

## Verdict gate (mandatory)

No finding is classified CRITICAL or TRUE POSITIVE on a detection-engine severity alone. A
detection, even at CRITICAL, is a hypothesis. Before escalating you MUST have at least one of:

1. Threat-intel confirmation, a malicious verdict from threat intel (`ti_vt_lookup` or a
   connected provider: high detection ratio, confirmed actor, malicious sandbox verdicts).
2. MDR / analyst confirmation, check the alert's notes and history (`uam_get_alert` returns both)
   FIRST. If MDR
   marked the alert False Positive or Benign, that verdict takes precedence over the engine
   severity. Do not override it without new evidence they did not have.
3. Multi-source corroboration, the same IOC or behaviour independently confirmed as malicious
   across 2+ unrelated sources (not the same engine firing repeatedly, and not SentinelOne's
   `alert`, `indicator` or `ActivityFeed` records quoting the same detection).

If none exist, the maximum classification is **SUSPICIOUS - Pending Confirmation**.

> Lesson learned: a PowerShell/ransomware alert (CRITICAL, Fileless engine) was initially treated
> as a confirmed true positive on the engine classification alone. MDR later confirmed it as
> False Positive - Benign. Detection-engine severity is never a final verdict.

`TRUE_POSITIVE_BENIGN` (detection real, cause benign) is treated like FP/Benign for precedence, do
not override without new evidence.

**Alerts a person raised by hand.** An analyst can raise an alert straight from an Event Search
result, with no detection rule behind it. Recognise these before reading the verdict:

- "Mark as alert": in Custom alerts, product STAR, detection engine "Custom Rule", Initiated by a
  named user rather than a rule.
- "Mark as suspicious" / "Mark as threat": the threat record shows `detectionEngines` Manual and
  `initiatedBy: "dv_command"` with `initiatingUsername`; in the `alert` data source,
  `finding_info.analytic.name` is `Deep Visibility Command`. A suspicious mark arrives with
  `analystVerdict: TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS`, set by the mark within seconds (activity
  2030).

That verdict records the hunter's escalation, not a review of the alert: it is not a Benign
precedence verdict and does not close the question. Read the alert notes and the hunter's query
for the reason it was raised, then investigate it like any other alert. The threat name is the file name, and in the measured case
the alert name was the file name plus a behavioural indicator, so do not read either as the
hunter's conclusion.

**Alerts on a Remote Shell session.** From Windows Agent 26.2, Remote Shell runs through a new
console host. On endpoints without Live Security Update LunarWin263-2.1 (pre-installed from Windows
Agent 26.3.1), detection logic can flag the session itself, including on domain controllers.

What a session looks like on a Windows Agent 26.3.3 domain controller (measured):

- Process chain: `SentinelRemoteShellHost.exe` (in `C:\Program Files\SentinelOne\Sentinel Agent
  <version>\`, signed by SentinelOne, SYSTEM) starts `C:\Windows\System32\conhost.exe`, which
  starts `powershell.exe -NoProfile -NoExit -EncodedCommand ...` as `nt authority\system`. Commands
  typed in the session are children of that `powershell.exe`. `conhost.exe` as the parent of the
  shell is the marker of a session.
- At session start, before anything is typed, the shell's storyline carries behavioural
  indicators such as `PersistentEncodedCommand`, `ObfuscatedPSCommand`, `LSASSMemoryAccessed` and
  AMSI indicators, and the platform rule "Potential PowerShell Encoded Command" (Info) raised an
  alert in that storyline.
- The agent record's `inRemoteShellSession` reads `true` while a session is open.

Before reading such an alert as hands-on-keyboard activity, check:

- the process chain above (`SentinelRemoteShellHost.exe` then `conhost.exe` then the shell), and
  whether the alert's storyline is the session shell's;
- the agent version, and whether Live Security Updates are enabled;
- that a console user opened a Remote Shell session to that agent at that time: in
  `dataSource.name='ActivityFeed'`, activity `3201` (session created) and `3203` (session ended)
  for the endpoint, joined on the session ID in `data.channel_id`;
- what the session ran: activity `3400` points to the session transcript, and the commands are
  child processes in the session shell's storyline (see mgmt-console-api
  `references/WORKFLOWS.md`, Remote Shell);
- that the user and source IP are expected. Only a console user can open a session (a service
  user is refused), so a session always names a person.

Commands run inside the session are still monitored: judge them on their own. A compromised
console account with Remote Shell is a real access path, so the initiator check is not optional.

## IOC enrichment is mandatory and external-only

Every external IP, domain, URL, or file hash is enriched through threat intel (by default the
built-in `ti_vt_lookup` in s1-secops-mcp, or any provider the user has connected) before a
verdict, then pivoted with `ti_vt_relationship` (contacted domains/IPs, dropped files, related
threat actors) to expand the picture. `found: false` is "no reputation data", never "clean". If
no threat-intel tool is listed, say enrichment could not be run and cap the verdict. RFC1918 / internal / no-external-indicator events are
enrichment-N/A; state that explicitly and never fabricate a lookup.

Lateral Movement alerts carry an **exclusion hash** (`exclusionHashes.sha1` / `sha256`, or a
`related_analytics[]` entry named `LM Exclusion Signature`). It is a hash of the source IP and
username, not a file, so it is never a file IOC: do not send it to threat intel. Take the source
from `detectionTime.attacker { ip host }` and the target account from
`detectionTime.targetUser`; an internal source IP is enrichment-N/A like any other RFC1918 value.
Field placement: `mgmt-console-api/references/UNIFIED_ALERTS.md`, "Lateral Movement alerts".

## Session init before any query

- Enumerate `dataSource.name` live (`| group UniqueDataSourceNames = array_agg_distinct(dataSource.name) | limit 1000`).
  Reuse the project schema cache (`s1_sdl_schema_cache.json`) if it is within TTL; otherwise
  discover and cache.
- Discover each source's schema before querying it. Do not assume a field namespace
  (vendor-prefixed, OCSF `src.ip.address`, `unmapped.*`) applies until confirmed this session.
- Trailing-underscore fields (`severity_`, `status_`) are SDL's reserved-name rewrite and ARE the
  canonical queryable field; numeric OCSF variants (`severity_id`, `status_id`) live alongside.
- Cast string-prone numeric fields with `number()` before arithmetic or `>=` comparisons; SDL
  columns can be type-locked to string even when values look numeric.

## Anomaly checklist (apply to every log result)

Frequency (any entity far above expected), timing (off-hours, weekend, 3am), geolocation
(first-ever country/ASN), baseline deviation (does this host/user normally do this), volume
(bytes/connections/events vs peers), new entity (first appearance of an IP/domain/user/process),
privilege (low-priv account doing admin-only actions), chain (does the event make sense before and
after, e.g. PDF opened -> PowerShell -> outbound). Any "yes" -> enrich and cross-correlate before
closing.

## OCSF severity_id

0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical, 6 Fatal. Filter High+ with
`severity_id >= 4` (cast with `number()` if the column may be string-typed).

On Windows Agent 26.3 and later, an alert's severity is calculated only from the detection logic that
is active. For the same activity, expect more alerts at
Informational and fewer at Medium and above than agents before 26.3 produce. A High+ filter, or an
unfiltered UAM query (which hides Informational alerts), therefore shows less of the picture on these
agents. Include Informational when you count or compare alerts across agent versions.

## Name the trigger only when the alert marks it

Read `indicators`, `triggerMarked` and `triggerIndicatorUid` from `uam_get_alert`. Each indicator has
`primary`, `eventTime` and `eventSearchParams` (the steps to reach the event are in the
`mgmt-console-api` skill's `references/UNIFIED_ALERTS.md`, "From an alert to the event that triggered
it"). `indicators: null` means the console did not return them, not that there are none.

- Exactly one indicator with `primary: true`: that is the trigger. Cite it.
- None marked: write "the alert does not mark its trigger". Run each indicator's `filter`, then build
  the order from the storyline by `event.time`. Do not name the first or the most severe indicator as
  the cause.
- An `eventTime` within about a second of `detectedAt` is the detection time. Take the time of the
  activity from the event itself, and use that in the timeline and in any detection-gap figure.
- Agent alerts carry the product `EDR` on workstations and `CWS` on servers and Linux. Count both.

## PowerQuery syntax rules (non-negotiable)

- Sort descending `| sort -field`; ascending `| sort field`. Never `sort field desc`.
- Never a bare `*` as the initial filter (HTTP 400). Use a field-presence check like
  `event.time=*` or `dataSource.name=*`.
- Never `| head N` (invalid, 500). Use `| limit N`.
- `field contains 'x'` errors; use `field contains:anycase("x")`.
- Bracketed array fields (`resources[0].*`) work in `columns`/`group by` but NOT as a filter
  predicate. Split queries per `dataSource.name` rather than ANDing across schema families.

## Windows authentication triage (validated)

- `winEventLog.description` holds the full Target/Source/Status block; use it when
  `winEventLog.data.event.eventData.*` names are uncertain.
- Core IDs: 4625 fail, 4624 success, 4768/4769 Kerberos, 4771 pre-auth fail, 4776 NTLM, 4740 lockout.
- 4625 SubStatus: `0xC000006A` wrong password (user exists), `0xC0000064` no such user,
  `0xC0000234` locked, `0xC0000072` disabled, `0xC000006F`/`0xC0000070` time/workstation restriction.
- Pattern shapes: spray = 1 password x many accounts; brute = many passwords x 1 account (external
  source); benign service account = many rapid fails x 1 account from a known internal host that
  ALSO has same-day successful (often Kerberos) logons and no lockout. Confirm the shape before
  labelling a "password spray".
- DC determination: trust AD DN / OU placement and tags over an `is_dc_server` boolean (observed
  `false` on a confirmed DC). Identity/Ranger AD alert depth comes from DC Windows Security auth
  events, not EDR process storylines.

## Communication

Lead with the verdict, confidence word, and evidence count, then the support. Example: "True
positive, high confidence, based on 3 PowerQueries, threat-intel enrichment of 4 IOCs, and MDR's
closing note on the alert." Distinguish observation ("host X had 12 high-severity alerts in 24h")
from inference ("host X is likely compromised"), and cite the query behind each number inline.
