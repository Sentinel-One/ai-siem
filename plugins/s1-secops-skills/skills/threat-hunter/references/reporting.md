# Reporting

Two reports, for two readers.

| Report | When | Built with |
|---|---|---|
| Hunt report | every run that found something, and a scheduled summary (daily or weekly) | the run case, report type `hunt`, `build_report.py` (offline HTML and Markdown) |
| SOC leader report | a group reached a confirmed or consistent-with verdict and became an incident | CLAUDE.md Reporting Standards (12 sections, `.docx`), after Loop C |

## Hunt report

The run case already holds everything: the plans, the redacted query log, the hit and DFIR files,
the CVE priorities. The steps:

1. `hunt_report.py annexes --case-dir <run> --registry <home>/hunt_registry.json` writes:
   - Annex C, coverage: sources hunted (family, event-type field, volume, queries), ATT&CK coverage
     per tactic (techniques, observable here, library hunts, hunts run, techniques hunted), hunts not
     run by reason with examples, and blind spots by missing source family.
   - Annex F, findings: entity groups, every hit with fingerprint and status, and the Tier 2 query
     table per entity.
   - Annex V, threat-led hunting: P1 to P3 CVEs with reasons, asset counts, affected software, EPSS, KEV date
     added, newly KEV, ransomware use, fix availability and the hunts mapped.
2. `gen_query_annex.py --case-dir <run>` writes Annex Q from `raw/pq_log.jsonl`: every query, its
   window, status and row count.
3. Write `report/src/body.md` (case file, not shipped) from the hunt skeleton: Executive summary, Scope sources and method,
   Findings, Deep dives, Threat-led hunting, Coverage and blind spots, Recommendations, Limits and
   open questions. Answer or delete every TODO.
4. `hunt_report.py check --case-dir <run>`: fails on a step the run still owes (a plan compiled but
   not run, Tier 1 or Tier 2 targets not hunted, P1 or P2 CVEs ranked but not hunted), on leftover
   TODO text, on a CVE or fingerprint the run did not produce, on a missing Annex Q, and while
   body.md does not disclose truncated or PARTIAL results or Tier 0 signals dropped over the cap.
5. `build_report.py --case-dir <run>` renders the neutral HTML and the Markdown edition under
   `deliverables/`, named `<organization>_Hunt_Report_v<version>_<date>` (`_DRAFT` before the date
   until the report is released).

Writing rules:

- Lead with the verdict, its confidence word and the evidence count.
- Cite hits by fingerprint and queries by their Annex Q entry. Every number comes from a run file.
- Keep "no evidence of" (ran, nothing matched) apart from "cannot see" (no source or field).
- Name what was suppressed and why; suppressed is not absent.
- A quiet run is still reported: the coverage, the CVE exposure and the blind spots are the value.
- Tenant values (hosts, users, addresses) belong in the customer's report; they never go back into
  the skill or a shared document.

## SOC leader report for an incident

When a group becomes an incident, `soc-investigator` (LONG) or the `sdl-solutions` incident
post-mortem builds the timeline. The SOC leader report then follows CLAUDE.md Reporting Standards:
executive summary, timeline, affected assets, IOC table with threat-intel verdicts, threat actor
profile (only with a `related_threat_actors` result), ATT&CK mapping with gaps, root cause, threat
intelligence summary, actions taken, recommendations, automation suggestions and risk rating. Take
the hunt's contribution from the run case: how the activity was found (hunt, tier, fingerprint),
what Tier 2 showed, and which CVE, if any, the playbook linked it to.
