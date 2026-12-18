# Evidence reuse

`scripts/dl_evidence.py` keeps what a session proved (dispositions, backtests,
profiles, diffs, proofs, findings, changes, and snapshots of the `/monitors`
file) so a later session reuses it instead of redoing it, and never mistakes
an old decision for a current one.

The store lives in the user's working folder, by default
`./detection-evidence` (`--dir` to change it). It never lives in the skill
repository: a write whose directory resolves inside the repository is refused.
Evidence holds tenant data and stays out of version control.

## Commands

```bash
dl_evidence.py add --kind disposition --subject rule=<id> --title "<what was decided>" \
    --citation "<alert id, query id, file or url>" [--data file.json | --file path] \
    [--valid-days N] [--supersedes ID]
dl_evidence.py find [--kind K] [--subject rule=<id>] [--text Q] [--include-stale]
dl_evidence.py show ID
dl_evidence.py stale
dl_evidence.py monitor-snapshot monitors.json --subject monitor=<name> [--citation C] [--title T]
```

`--dir DIR` goes before the command. Subject keys are `rule`, `monitor`,
`source` and `useCase`.

## Record (`dl-evidence/1`)

```json
{"schema": "dl-evidence/1", "id": "disposition-rule-1-3f2a9c0d1e7b", "kind": "disposition",
 "subject": {"rule": "rule-1"}, "title": "backup agent matches are benign", "createdAt": "2026-12-01T00:00:00Z",
 "validDays": 90, "citation": "alert <id> verdict FALSE_POSITIVE", "data": {}, "supersedes": "<older id>"}
```

- The id is stable: the kind, a slug of the subject and the first 12 hex
  digits of the SHA-256 of the content. Adding the same content again returns
  the existing record. If that record is stale, adding it again counts as
  re-verification: its `createdAt` restarts and `refreshedFrom` keeps the old
  time. Re-add only after re-running the check that produced it.
- `data` holds inline JSON (`--data`). `file` describes a copy kept under
  `<DIR>/files/<id>/` (`--file`), with its SHA-256 and size.
- Default validity in days: profile 30, backtest 30, disposition 90, monitor
  90, finding 90, diff 90, change 90, proof 180.

Layout: one JSON file per record in `<DIR>/records/`, copied files in
`<DIR>/files/`, and `<DIR>/index.json`, rebuilt on every write. Each write goes to
a temporary file and is moved into place, so a reader never sees a partial
record or index.

## Freshness

Every `find` and `show` result carries `ageDays`, `stale`, `supersededBy` and
`status` (`current`, `stale` or `superseded`). A record past its `validDays`
is stale; a record named by another record's `supersedes` is superseded.
`find` hides both by default and always reports how many it hid
(`excluded.stale`, `excluded.superseded`). `--include-stale` lists them with a
`warning`; they are history, not current decisions. `stale` lists every
expired record.

## Monitor snapshots

`monitor-snapshot` stores a copy of the `/monitors` file (as `sdl_get_file`
returned it) as a `monitor` record. When `/monitors` cannot be read later,
`find --kind monitor` returns the snapshot with its age, and its `filePath`
feeds `dl_intake.py monitors` (`monitor-migration.md`). State the snapshot's
age in the packet: a config read from a snapshot is as old as the snapshot.

## Validation records

```bash
dl_evidence.py --dir ev/ import-validation detection_validation.jsonl [--measured-at 2027-01-15T00:00:00Z]
```

Imports JSON lines with `candidate` and `test` (plus any of `kind`, `window`,
`label`, `result`, `rows`, `query_id`): one record per line, subject
`rule=<candidate>`, the whole line as data. A read-only query becomes a
`backtest` record, an alert test a `proof` record. Each record is dated by the
end of its window (`2027-01-01..2027-01-30`), so it goes stale from when it
was measured. A window with no date (`7d`) takes `--measured-at`, or else the
import time, and the result says its age is understated. A redacted query id
is cited as the file and line. Importing the same file again adds nothing.

## Refusals

Exit 2 for: a file or data over 5 MB, content that looks like a secret (a JWT,
a GitHub or Slack token, an AWS access key id, a private key header), an
unknown kind or subject key, an empty title or citation, a `supersedes` id not
in the store, and a store inside the repository. `show` of an unknown id exits
1.

## Rules

- Check the store before redoing work: `find --subject rule=<id>` (or
  `monitor=<id>`) first. `dl_tune_gate.py --evidence-dir` does it for a change.
- Never present a stale or superseded record as a current decision. Re-verify
  it, then add a new record with `--supersedes`.
- Store citations and summaries, not credentials. Evidence stays out of the
  repository.
- A record proves what was observed when it was made, at the scope it cites;
  it does not prove the tenant still looks that way.
