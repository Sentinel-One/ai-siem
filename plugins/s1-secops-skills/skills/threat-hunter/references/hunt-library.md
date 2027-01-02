# Hunt library format

The hunt library is source-agnostic. A hunt names **field roles** (who, what host, what process,
what destination) and **event kinds** (a process start, a failed logon), never vendor field names.
`scripts/hunt_compile.py` resolves both per source from this tenant's hunt registry
(`hunt_registry.json`, see `field-roles.md`) and writes the PowerQuery. A hunt the tenant cannot
run is skipped with a reason, and the skip is a coverage finding.

Files:

| Path | Holds |
|---|---|
| `assets/hunts/<TAxxxx>-<tactic>.json` | `{"tactic": "TA0002", "hunts": [<hunt>, ...]}`, one file per primary tactic |
| `assets/dfir_packs/<family>.json` | `{"family": "<family>", "queries": [<deep query>, ...]}`, the Tier 2 pivots |
| `assets/dfir_packs/selection.json` | pivot map, core sets per entity type, pivot roles, default budgets |
| `assets/roles.json` | roles, their candidate field paths, entity types, event kinds, source families |
| `assets/attack/enterprise-attack.json` | the pinned ATT&CK Enterprise catalogue (techniques, tactics, families, remap of retired ids) |

## Hunt

```json
{
  "id": "ep_lsass_access",
  "title": "Handle opened to LSASS",
  "tactic": "TA0006",
  "technique": "T1003.001",
  "techniqueName": "LSASS Memory",
  "description": "A process other than the usual system and security components opens a handle to lsass.exe.",
  "severity": "critical",
  "noise": "Antivirus, EDR, backup and password-filter software read LSASS; keep their names in the exclusion list.",
  "families": ["endpoint"],
  "legs": [{
    "name": "main",
    "kinds": ["remote_handle"],
    "keys": ["host", "process"],
    "where": [
      {"role": "target_process", "op": "contains_any", "values": ["lsass.exe"]},
      {"role": "process", "op": "not_contains_any", "values": ["msmpeng", "csrss", "wininit"]}
    ]
  }],
  "shape": {"kind": "match"},
  "sourceRef": "powerquery/examples/detection-library.md"
}
```

| Key | Rule |
|---|---|
| `id` | `^[a-z][a-z0-9_]{2,63}$`, unique across the library and the DFIR packs |
| `tactic` | a TA id of the pinned catalogue, and one of the technique's tactics |
| `technique` | a live technique id of the pinned catalogue (`T####` or `T####.###`) |
| `severity` | `low`, `medium`, `high` or `critical` |
| `noise` | what usually explains a benign hit; read before calling a hit malicious |
| `families` | subset of `endpoint`, `identity`, `network`, `proxy`, `cloud`, `saas`, `email` |
| `legs` | one or more independent queries; a source runs every leg it can resolve and the rest are skipped per leg. `fail_then_success` needs legs named `fail` and `success`, both resolved on the same source |
| `anomaly` | `true` for baseline hunts (`first_seen`): these need a warm baseline before they report |
| `sourceRef` | optional: the skill reference the hunt idea comes from, so the two stay in step |

### Leg

| Key | Rule |
|---|---|
| `name` | leg name |
| `kinds` | event kinds from `roles.json` `kinds`, or `["any"]` |
| `where` | predicates, ANDed; each predicate is an OR over every field of its role in the source |
| `keys` | group keys: roles, or an array of alternative roles (`["user", "email"]`, the first one the source has). The first key holding an entity role is the hit's primary entity. A `match` hunt needs only the first key on an event (the others may be empty); other shapes need every key |
| `optionalKeys` | keys used only when the source has them |
| `bucketMinutes` | adds a time-bucket key `tb` (burst, beacon, per-bucket distinct) |
| `sums` | numeric roles to sum (`bytes_out`) |

### Predicate operators

| `op` | Compiles to |
|---|---|
| `contains_any` | `(f contains:anycase("v1") or f contains:anycase("v2") ...)` over every field of the role |
| `not_contains_any` | `!(f contains:anycase("v1") or ...)` for every field of the role |
| `equals_any` | exact match; numbers unquoted |
| `equals_num` | `(f = 445 or f = 3389)`; `values` are digit strings |
| `gt_num` | `number(f) > N` in a `\| filter` stage; `values` holds one digit string |
| `present` | `f = *` |
| `absent` | `!(f = *)` for every populated field of the role. A role the source never fills is unresolved, not absent |
| `is_true` | `f = true` |
| `any` / `all` | OR / AND of the predicates in `of` (`role` is not used). In `any` a child whose role the source lacks is dropped; in `all` it makes the predicate unresolvable |

Values are literals written into the library, never tenant data. They are escaped by the compiler.

### Shapes

| `kind` | Fields | A row becomes a hit when |
|---|---|---|
| `match` | `minCount` (default 1) | `n >= minCount` |
| `threshold` | `minCount` | `n >= minCount` |
| `burst` | `minPerBucket` | one time bucket holds `n >= minPerBucket` |
| `distinct` | `by`, `distinctOf`, `min`, `perBucket` | one `by` value has `>= min` distinct `distinctOf` values (per bucket when `perBucket`) |
| `fail_then_success` | `minFailures` | `>= minFailures` failures and a success for the same user and source after the first failure |
| `first_seen` | `baselineDays`, `noveltyKeys`, `maxCount`, `minDistinct`, `external` | the aggregate over the first `noveltyKeys` keys first appears inside the hunt window (the query reaches back `baselineDays`) |
| `beacon` | `minBuckets`, `maxCv`, `minTotal` | hourly buckets `>= minBuckets`, total `>= minTotal`, interval coefficient of variation `<= maxCv`, public destination |
| `volume` | `sumRole`, `minSum` | summed bytes `>= minSum` |
| `travel` | `withinMinutes` | successes from two countries (or two public /16 networks) within the window |
| `filter` | `role`, `test` (`nonstandard_port`, `external_ip`, `lookalike_domain`, `ransom_ext`), `minCount` | the row passes the test |

## Deep query (Tier 2 DFIR pack)

The same leg format, scoped to one entity at run time:

```json
{
  "id": "cred_lsass",
  "family": "credential",
  "title": "Handles to LSASS from the entity",
  "tactic": "TA0006",
  "techniques": ["T1003.001"],
  "pivots": ["host", "user"],
  "families": ["endpoint"],
  "edr": true,
  "long": false,
  "leg": {"name": "main", "kinds": ["remote_handle"], "keys": ["process"],
          "where": [{"role": "target_process", "op": "contains_any", "values": ["lsass.exe"]}]}
}
```

`pivots` are the entity types the query can be scoped to (`host`, `user`, `ip`, `domain`, `hash`).
`edr: true` marks queries that need SentinelOne EDR fields (they compile only where the registry
saw them). `long: true` reaches back the long lookback, one slice per UTC day. `tactic` may be
`context` for baselining timelines with no technique.

## Adding a hunt

1. Pick the technique from `assets/attack/enterprise-attack.json` and check its `families`.
2. Write the hunt with roles and kinds that already exist in `assets/roles.json`. Add a role path
   or a kind value only as a field name or a discriminator literal, never a tenant value.
3. Run `python3 scripts/hunt_compile.py validate` (ids, techniques, tactics, roles, kinds, shapes).
4. Compile it against a hunt registry and run the query once on a tenant that carries the source
   before relying on it; a hunt that has never matched a real event is unproven.
