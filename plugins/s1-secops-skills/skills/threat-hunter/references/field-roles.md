# Field roles and the hunt registry

Hunts never name vendor fields. They name **roles** (`host`, `user`, `process`, `dst_ip`,
`registry_path`) and **event kinds** (`process_start`, `auth_failure`). `assets/roles.json` lists the
candidate field paths for each role and the discriminator values for each kind. The **hunt registry**
records which of those candidates each source in this tenant actually populates, per event type.
`hunt_compile.py` joins the two and writes the PowerQuery.

## roles.json

| Key | Holds |
|---|---|
| `discriminators` | the fields that name an event type: `event.type`, `winEventLog.id`, `activity_name`, `class_uid` |
| `roles` | `{role: {entity, paths, fallbackPaths?, probeWith?}}`. `entity` (`host`, `user`, `ip`, `domain`, `url`, `process`, `cmdline`, `file`, `hash`, `package` or null) makes the role a hit's primary entity when it is a group key. `fallbackPaths` join only when no path in `paths` is populated, or every populated one is collapsed (see the distinct-value probe below; the user role falls back to `actor.user.uid` and `unmapped.userIdentity.arn`). A source override that maps a fallback path to the role makes it a primary path for that source. `probeWith` lists fields that mark a record type: when the cache shows one of them, all the role's paths are probed (the `k8s_*` roles use it, because few audit events carry a request body) |
| `derived` | roles computed from others, described in words; the compiler implements them (below) |
| `sourceOverrides` | `{dataSource.name: {field: role}}` for sources whose fields no generic path covers. Field names only |
| `kinds` | `{kind: [{field, values, where?}]}`: an event kind as discriminator values, optionally narrowed by a predicate |
| `families` | `[[family, regex], ...]` matched against source name, vendor and category |

Derived roles split the `process` and `cmdline` paths, whatever `roles` lists for them:

| Role | Fields |
|---|---|
| `process` | process paths without `parent` and not starting `tgt.` (the actor) |
| `parent_process` | process paths containing `parent` (any case) |
| `target_process` | process paths starting `tgt.` (the created or targeted process) |
| `cmdline` | command-line paths without `parent` |
| `spawn_parent`, `spawn_child` | creator and created process of a process start: `process`/`target_process` where the source has target fields (SentinelOne), else `parent_process`/`process` (Windows 4688) |
| `process_any` | `process` plus `target_process` |
| `event_type` | the source's discriminator field |

## The registry

`hunt_registry.json` is per tenant and lives in the hunter home beside the state file. Rebuild it
when it is older than 30 days, when a source is added, or when a hunt skips with "role X is not
present" for a source you know carries that field.

```json
{"registry_version": "<UTC>", "ttl_days": 30,
 "sources": {"<dataSource.name>": {
   "vendor": "...", "category": "...", "family": "endpoint", "discriminator": "event.type",
   "events": 123456,
   "types": {"Process Creation": {"n": 50211, "fields": {"src.process.name": 50211, "...": 0},
                                  "values": {"class_uid": ["1007"]}}}}}}
```

`values` lists, per event type, the values the other discriminators carry (up to 50 each), so a
kind keyed on `class_uid` or `activity_name` resolves on a source whose discriminator is
`event.type`. A list cut at 50 is marked in `valuesTruncated`, and a kind then resolves on the
field alone.

`registry-plan` writes one probe query per source per 40 candidate paths:
`tag != 'logVolume' and dataSource.name = '<src>' | group n=count(), p0=count(<path> != null), ... by dataSource.vendor, dataSource.category, <discriminators> | sort -n | limit 300`.
A wildcard array path (`email.to[*]`) is counted by length (`| let a0 = len(email.to[*])`, then
`p0=count(a0 > 0)`): an absent array reads as an empty array, which `!= null` counts on every row.
Candidates come from the shared schema cache (`--schema-cache`, required): a candidate is probed when
the cache shows it or a sibling of it (another field of the same parent object, since a few sample
events miss sparse fields) or a `probeWith` field of its role, and a source with no schema there (absent, or under
`pending_rediscovery`) is not probed and is listed in the plan's `skipped` with the discovery step to
run. A cache older than its `ttl_days` is refused. The cache is the one every s1-secops skill builds
with `powerquery_enumerate_sources` and `powerquery_schema_discover` (CLAUDE.md Steps 0 to 2). `registry-build`
picks each source's discriminator (the one populated on most events), sums field population per
event type, keeps the other discriminators' values, and classifies the family (`case.json`
`hunt.sourceFamilies` wins). SentinelOne's own derived streams (`alert`, `indicator`,
`ActivityFeed`, assets, vulnerabilities, misconfigurations, findings) are never hunted: they quote
detections and are not independent telemetry.

The probe window is the last 24 hours of the case window (`--hours`; 0 for the whole window), so a
7-day run does not probe every source over 7 days. A type with no events in the probe window is not
in the registry, and hunts on it skip with "discriminator values not in the registry": raise `--hours`
for a source whose event types are rare. Probes are group queries: a timed-out probe heals with
`resplit` like any other query.

Each source also gets one distinct-value probe over its user, host and IP candidates
(`| group n=count(), d0=estimate_distinct(<path>), ... | limit 1`), recorded as the source's
`distinct` map, measured across the whole source. On a source with 100 or more events, a field is
collapsed if it holds one value, or if another field of the same role holds at least 10 times as
many values (100 times for a fallback path, which is often per session) and at least 100. A
collapsed field ranks last, and fallback paths join a role only when every populated primary field
is collapsed. That catches a parser that writes one generic value for a whole identity type, such
as every assumed-role session in a cloud audit log. This probe is optional: when it
fails, the count is unknown, `resplit` leaves it alone and the registry builds without it.

## Sources without a family

A source whose name, vendor and category match no family pattern is not hunted. Classify it in the
run's `case.json`:

```json
"hunt": {"sourceFamilies": {"<dataSource.name>": "network"}}
```

Families: `endpoint`, `identity`, `network`, `proxy`, `cloud`, `saas`, `email`. Pick by what the
events describe, not by vendor. A firewall that also logs VPN logons is `network`; its logons are
still hunted when the logon kind resolves for it. Web application firewalls, CDNs and web servers
(HTTP requests with a URL and a user agent) are `proxy`, DNS servers are `network`, and Azure resource
logs (Key Vault, Storage, Graph activity) and Kubernetes audit logs (`EKS Logs`) are `cloud`.

## Skip reasons

| Reason | Meaning | Action |
|---|---|---|
| `no primary source of family X` | no source of the hunt's families has events | a coverage gap: onboarding |
| `no K events in this source (discriminator values not in the registry)` | the kind's event types did not occur in the probe window | raise `registry-plan --hours`, or add the source's literal to the kind |
| `role X is not present` | no candidate field for the role is populated on those event types | add the source's field to `sourceOverrides`, or accept the gap |
| `query refused: ...` | a value failed the safety check, or the guard refused the query | fix the library entry |

A new path or kind literal goes into `roles.json` as a field name or discriminator value only, and is
proven by rebuilding the registry and seeing the hunt compile.
