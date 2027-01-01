# Source readiness (L2)

The discovery gate (`references/intake.md`) proves the rule's field names exist
on the tenant and hold data. A source can pass it and still not support the
rule. Before designing or tuning, settle the questions below for each source the
rule reads; a rule over two sources answers them twice. Record each answer with
its evidence, or as unknown, in the packet's limitations.

For a source previously assessed, first look up its monitor by exact name in
the local evidence index (`evidence-index.md`). The linked source profile can
recover citations for the source, parser, lag and field observations. A profile
is historical context: its hash does not make a field check current or settle
an unknown source behavior.

| Question | Evidence that settles it | If unsettled |
|---|---|---|
| Which `dataSource.name` or `serverHost`, and parser | The enumeration by both anchors (`dl_sources.py discover-queries`, then `reconcile`), a query that ran, or the parser file. Names that differ by case or a hyphen are different sources; a source with no `dataSource.name` is found only by `serverHost` | Unknown: never infer it from the product name |
| Schema family (raw, OCSF, vendor namespace) | The discovered field list | Unknown: no raw-to-OCSF mapping unless labelled inferred |
| Fields present and populated | The discovery gate (`fieldCheck`) | The gate blocks the payload and the proof |
| Fields present together | The co-occurrence probe (`__together__:<query>`) | `W_FIELDS_NOT_TOGETHER`: an AND across fields on different event types never matches |
| Meaning and units of each field | Vendor documentation, a controlled event, or the source owner | Keep any numeric threshold on that field as a placeholder |
| Who acted: a person, a delegated app or a service account | A field that states it, and the attribution share: events carrying every attribution field together (`dl_sources.py profile`) | Inferred at most, never from a user-name field alone. A caller's "verified" identity link is a claim until a query joins the two |
| Event time versus ingest time | A measured lag (the vendor's event time against `timestamp`, `dl_sources.py profile-queries --event-time`): p50, p95 and max | Unknown: do not size a window or lookback from a guess; `dl_tune_gate.py` withholds a lookback change |
| Event variants (desktop, mobile, web; event subtypes) | Per-variant counts of a discriminator field, and the field lists compared (`dl_sources.py variants`) | Scope the rule to one variant; never treat variants as equivalent without proof |
| Parser or OCSF migration in flight | The parser's `metadata.version` history | Note it: field names may move |

A source missing from a 24-hour enumeration is not proof that it is absent;
widen the window before concluding it is not ingested here.

A valid source profile (`source-profiles.md`) can reuse exact observed field
names for the same tenant, selector and parser version. It cannot establish
current population, co-occurrence, field semantics outside its observed
window, or a cross-source join. Run the existing L2 probes and apply
`cross-source-evidence.md` to every proposed join.

## Picking between sources

When more than one source could carry the behaviour, prefer the one that
records it directly, is verified on this tenant (discovered and probed, over
documented, over assumed), states who acted, has reliable event time, and joins
to the rule's entities. Sources that share one egress point count as one
observation, not two. A conclusion about a person needs at least two independent
sources. Check existing platform and custom rules (L1) before proposing a new
rule on any of them.

## Live queries

Discovery and probes are read-only, but they still read tenant data. Run only
aggregates (counts) unless the user asks for rows, bound every query by source,
scope and a fixed window, and stop on a cap hit or a timeout rather than
widening the query. A timeout, a syntax error or a cap hit is not a transient
failure to retry. In offline or read-only work, finish the design, list the
exact probe queries for the user to run (`dl_intake.py probe`), and report the
rule as blocked on the discovery gate rather than guessing its fields.
