# Local evidence index (Stage 1)

Before asking for another monitor export or rerunning telemetry, check the
local index by the monitor's **exact** label:

```bash
python3 <this skill's folder>/scripts/dl_evidence_index.py lookup <monitor-name>
```

The script reads `DETECTION_LAB_EVIDENCE_INDEX` if set, otherwise
`<working directory>/proof-runs/evidence-index.json`. Keep that directory out
of version control: it holds tenant evidence. An analyst can pass `--index PATH` instead. Keep
the index and source profiles outside Git when they refer to tenant data. The
index stores file paths, hashes, provenance and accepted decisions; it does
not copy monitor definitions, telemetry or investigation results.

An index entry has this shape (all values below are synthetic):

```json
{
  "schema": "dl-evidence-index/1",
  "sourceProfiles": [{
    "id": "example-drive",
    "path": "profiles/drive.json",
    "sha256": "<SHA-256 of profile file>"
  }],
  "monitors": [{
    "name": "example_mobile_download",
    "sourceProfile": "example-drive",
    "config": {
      "path": "original/monitors_body.txt",
      "sha256": "<SHA-256 of exact HJSON body>",
      "exportPath": "original/monitors_export.txt",
      "exportSha256": "<SHA-256 of saved /scalyr/monitors export>",
      "version": 123
    },
    "querySha256": "<SHA-256 of exact query string>",
    "decision": {
      "status": "accepted",
      "disposition": "KEEP",
      "placement": "SDL pqEvent",
      "recordPath": "decisions/example.json",
      "recordSha256": "<SHA-256 of accepted decision record>"
    }
  }]
}
```

The referenced source profile follows `source-profiles.md` and is validated by
`dl_profile.py`. It must be a local assessment (`template: false`), not one of
the distributed starter templates. Its selector, parser, field, lag and other
claims retain their individual evidence status and expiry. The manifest links
a monitor to one profile so later work can reuse source context without
searching for filenames. An expired or invalid profile fails the lookup.

For a machine-checked decision, the private decision record is JSON with
`schema: dl-accepted-decision/1`, the exact monitor `name`, `status: accepted`,
`disposition` and `placement`. Lookup rejects an index entry that differs from
that record. An existing accepted Markdown record can also be referenced and
hash-verified; in that case the index's disposition is an analyst
transcription, which the output labels accordingly.

Paths may be absolute or relative to the index file. Point them at the
existing read-only files; do not copy frozen evidence into the repository. An
index can be assembled after an analyst accepts a decision. The lookup checks
SHA-256 of the profile, config body, saved export and decision record; checks
the export's `/scalyr/monitors` name, version and exact body; then finds one
monitor by exact label and checks its verbatim query hash. A mismatch returns
`INVALID` with no decision. An absent label returns `NOT_FOUND` with no
decision. Neither outcome authorizes substituting a similar monitor.

`VERIFIED` returns the **previously accepted** disposition and placement. It
does not recalculate placement or confer an approval to write. The existing
field discovery, source-readiness, backtest, alert-proof and deployment gates
still apply. Historical counts do not become a `dl_placement.py` backtest
unless they have that script's measured, cadence-bucketed input fields.
