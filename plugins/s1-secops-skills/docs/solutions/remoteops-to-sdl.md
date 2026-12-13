# Solution: RemoteOps Results to SDL

Run a RemoteOps Data Collection script on chosen endpoints and land its results in the Singularity
Data Lake as structured events. No parser and no token on the endpoint: the agent ships the results
file and the Data Lake splits it into one event per record, ready for Event Search, dashboards and
scheduled detections.

This is part of the `sdl-solutions` skill. Playbook:
[`sdl-solutions/references/remoteops-to-sdl.md`](../../skills/sdl-solutions/references/remoteops-to-sdl.md).
API reference:
[`mgmt-console-api/references/tags/RemoteOps_Scripts.md`](../../skills/mgmt-console-api/references/tags/RemoteOps_Scripts.md).
A packaged example: [PQC readiness](pqc-readiness.md).

## Run it with one prompt

- *"Run this script on these endpoints and send the results to the Data Lake"*
- *"Why are my RemoteOps results not showing in Event Search?"*

## Before you start

- RemoteOps on the site, and Data Lake ingest and retention.
- A role that can view RemoteOps output and run Data Collection scripts. Uploading, editing and
  running Data Collection scripts ask the console user to re-authenticate (2FA or SSO).
- A Data Export Profile whose destination is this Data Lake.
- Agents that collect a results file: Windows 23.1+, macOS 23.1+ and Linux 23.2+ for the preferred
  `S1_OUTPUT_DIR_PATH`; older agents collect a fixed `dataset.json` path.

## What happens

1. **Ids.** The script, the explicit endpoints and the Data Export Profile, shown to you before
   anything runs. A whole site or OS is never targeted.
2. **Guardrails.** Where the site uses them, a guardrail check first; a matched run waits for a
   different person to approve it, and the request expires after 7 days.
3. **Run.** The script runs with the Singularity Data Lake destination, the profile, a keyword for
   the run and approval required.
4. **Landing proof.** Records per endpoint for the run. Delivery is judged by the records in the
   Data Lake; agents with no summary record are the ones to re-run.
5. **Build on it.** Dashboards and scheduled rules over the new events.

## How results land

One event per record of the script's results file, with the script's fields at the top level and
no parser, queryable in the XDR view of Event Search under `event.type = 'RemoteOps Scripts'`.
Every event carries the run (`task.parentId`), the endpoint (`agent.uuid`, `endpoint.name`,
`site.id`) and the script name (`task.runScript.name`). Console output arrives as separate events
with `artifact.type` set to `stdout` or `stderr`.

## Common causes of missing results

| Symptom | Cause |
| --- | --- |
| Task completed, nothing in Event Search | No Data Export Profile on the run, or the search is not in the XDR view |
| Run refused: "Destination profile is not allowed" | The chosen profile is not permitted for the run's account or site; use one created there |
| Some records, no summary | The timeout ended the run before the script finished; raise it above the scan time |
| Counts double | Queries match other events from the task too; filter on a field only the script writes |

## Read-only mode

Finding a run's results works in read-only mode. Running scripts needs write enabled
([read-only.md](../read-only.md)).
