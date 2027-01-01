# Reusable source profiles (dl-source-profile/1)

A profile records time-bounded claims about one source. The executable contract is `scripts/dl_profile.py`; it uses Python's standard library only. The eight files in `assets/source-profiles/` are starter templates, not tenant profiles.

A profile has `schema`, `id`, `family`, `source` (display name and aliases), `template`, `claims`, and `verificationQuestions`. Aliases are display hints, never equivalent `dataSource.name` selectors. Claims identify a `kind` and `name`, then a `status`, `value`, and `evidence`. Kinds cover selector, parser version, fields and types, event semantics, actor, target, application, delegation, time and latency, identity/device/document/session keys, OCSF, benign patterns, limitations, monitors, and detections. A field value contains at least `type`; other properties such as event types and co-occurrence may be added. Preserve prior claims in the private catalog's history when updating a profile.

- `UNKNOWN`: null value and evidence. State the verification question; do not invent a field or selector.
- `REPORTED`: a repository or source-owner claim, with `ref`, `scope`, `observedAt`, and `expiresAt`. It guides questions but cannot establish tenant field presence.
- `OBSERVED`: a bounded tenant observation. Evidence also needs `kind: tenant`, tenant, exact selector, parserVersion, windowStart, windowEnd, and queryId. The validator rejects expired claims. A new parser version invalidates reuse of the observed field list.

Keep tenant profiles in a private, versioned catalog outside the distributed skill. Keep employee data, identifiers and raw events out of this repository. Run:

```text
python <this skill's folder>/scripts/dl_profile.py validate profile.json
python <this skill's folder>/scripts/dl_intake.py probe spec.json
python <this skill's folder>/scripts/dl_intake.py coverage spec.json --profile profile.json --tenant TENANT --parser-version VERSION --probe counts.json --write
```

`schema` exports only current OBSERVED fields when selector, tenant, parser version and evidence agree. It never exports REPORTED or UNKNOWN fields. The direct `coverage --profile` path validates the same observations before passing their field list to the existing coverage command, and records profile expiry in `fieldCheck`. The optional `dl_profile.py schema` command prints a compatible cache shape for inspection, but do not save it as a substitute for `coverage --profile`. The profile can spare a repeated field-name enumeration for that same tenant, selector, parser version, scope and unexpired observation. It does **not** bypass L2 population or co-occurrence probes, the fieldCheck hash, lint, backtest, or alert proof. Stage A read-only inventory and existing-coverage checks still run for a new request.

A fresh tenant read is mandatory when the profile expires, parser or selector changes, the current tenant/scope differs, a field is missing or unpopulated, event semantics or units are unsettled, a new event family is required, co-occurrence is unknown, latency matters to a window, or a cross-source key has not been independently verified. A cache hit is never proof of current ingest. A source absent in a narrow window is not proof of no activity.

For a query across sources, inspect each profile separately and use the existing per-subquery coverage path. Keep the source-readiness questions in `source-readiness.md` and the evidence relationship rules in `cross-source-evidence.md` beside the profile. Existing monitor/detection references in claims are inventory pointers, not proof that a rule is currently enabled or effective.
