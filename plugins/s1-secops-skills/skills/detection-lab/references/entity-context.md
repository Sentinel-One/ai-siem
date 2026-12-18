# Entity context

An alert an analyst cannot pivot from is a ticket, not a detection. Every
detection names its entities, their roles, and the column each comes from.

## Canonical entities

| Kind | Typical columns (confirm per source in the schema cache) | Role |
|---|---|---|
| host | `agent.uuid`, `endpoint.name`, `src.endpoint.name` (for scheduled mappings see Binding below: map `agent.uuid` with its identifier type, not a hostname) | target or affected |
| user | `actor.user.name`, `src.process.user`, `user.email_addr` | actor or target |
| src_ip | `src.ip.address`, `src_endpoint.ip` | actor |
| dst_ip | `dst.ip.address`, `dst_endpoint.ip` | related |
| hash | `tgt.file.sha256`, `src.process.image.sha256` | related |
| process | `src.process.name`, `tgt.process.name`, `src.process.storyline.id` | related |
| cloud resource | `cloud.resource.uid`, `resources[*].uid` | target |

Field names vary by source and parser. Take them from `s1_sdl_schema_cache.json`
or `powerquery_schema_discover`, never from this table alone.

## Per rule type

- **Scheduled.** The group-by and aggregate output columns are what the alert can carry. Map up to three as `entityMappings`: `columnName` plus an optional `identifierType`. Never send `role`: it returned "Entity mappings feature is not enabled for this scope" on the test account. Each mapped column with a value becomes one alert resource, in mapping order, so map the device first. Do not map a column that every row shares.
- **Correlation.** The entity is what the sequence is joined on: `user`, `endpoint`, or `custom` with explicit groups. Built-in `endpoint` joins on `agent.uuid` or `device.uid`, not `endpoint.name`; built-in `user` joins on `actor.user.name` or `src.process.user`, not `user.name` (measured 2026-12-17). For a source whose host or user lives in another field, use `custom`.
- **First Seen.** The entity is the first tracked group. The value tracked for newness is the rest of the groups. A First Seen alert binds the device; the new value itself (the account, the relay, the process) is on neither the alert nor its stream record, so the analyst reruns the rule's query for the device and the alert time to see it. Put that query in the rule description or the packet.
- **Single event.** The alert carries the event, so put the entity fields in the filter's source data.

## Binding to assets

- An alert with no resolvable identifier shows "Unknown Device": the entity mapping is missing, or the device id was never enriched. The fix is the sdl-solutions asset enrichment solution (`sdl-solutions/references/asset-enrichment.md`), not this skill.
- **Single event:** the event needs `device.uid` set to the console agent id or the unified asset id, plus a `class_uid` (an endpoint class such as `1007`, or an Identity class such as `3002` with `user.uid`). With no class, or with only `agent.uuid` or a SID, the alert stays "Unknown Device". A fabricated id never resolves: it must match a real inventory asset.
- **Correlation and First Seen** bind the same way as single event: alerts from a correlation rule and a First Seen rule bound the real endpoint when the events carried `device.uid` (agent id) and `class_uid` 1007 (measured 2026-12-09). Correlation and First Seen alerts can type that first resource `device::other_device::unknown_device` while single-event alerts on the same hosts carry the asset's own type. The generic type is a label on the real asset: the resource's `internal_uid` equals the endpoint's unified asset id, the alert names that asset, and the asset's record lists the alert (measured 2026-12-09; one alert of the set was missing from the asset's alert count). E1 decides by id, so such an alert passes and the detail notes the type.
- **IP-keyed enrichment can bind the wrong endpoint** when the IP table is older than a DHCP change: one endpoint's current IP was mapped to a different endpoint in the table (observed 2026-12-09). Refresh the table first (sdl-solutions asset enrichment), and prefer agent id or uuid keys where the source carries them.
- **Scheduled:** map `agent.uuid` with `identifierType: agent.uuid` (the console editor's "Agent UUID"), or a column holding the console agent id, the unified asset id or the device serial number, and map it first. Measured on the test account (2026-12-09, real agent telemetry unless noted):
  - `agent.uuid` with `identifierType: agent.uuid` bound the real endpoint (two runs). EDR events carry `agent.uuid`, so no lookup is needed. Without the identifier type the same column bound an "Unknown Device" named after the uuid (two runs).
  - A mapped agent id or asset id column bound the real endpoint (agent id: three runs on two hosts).
  - A serial number column with `identifierType: serial_number` bound the real endpoint. The value is the agent record's `serialNumber`; EDR events do not carry it, so the rule must add it (a lookup or a literal).
  - An aggregate column works as well as a group-by key: `agent_id = any(device.uid)` for enriched sources.
  - EDR events carry no console agent id (`device.uid` was null on Linux EDR events). To map one anyway, add `| lookup device_agentid from <endpoint table> by device_agentuuid = agent.uuid` before `| group` and output `agent_id = any(device_agentid)`.
  - **Hostname needs the value on the asset record.** `identifierType: hostname` matches the asset's `hostname` field, not its name. Before mapping a hostname, check that field with `asset_inventory_search` (`fields: ["name", "hostname"]`); if it is null, map `agent.uuid` instead. On the test account every agent-backed asset had `hostname` null, and hostname mappings (account or site scope, API or console editor) bound a same-name placeholder or created a new "Unknown Device".
  - A MAC column with `identifierType: mac_addresses` did not bind, although the value matched the asset's `macAddresses`: it became an "Unknown Device" named after the MAC.
  - An IP column with no identifier type (the API accepts it) became an "Unknown Device" named after the IP. There is no IP identifier type.
  - Three columns in one rule (agent id, serial, MAC) gave two resources: the real endpoint, then the MAC placeholder. The agent id and serial resolved to the same asset and appeared once.
  - Identity types (`object_sid`, `object_guid`, `distinguished_name`, `user_principal_name`) and `cloud_resource_id` follow the same rule as hostname: the value must be present on the asset record. Binding to a real identity or cloud asset is not measured. A user column on an account with no identity inventory became an "Other Device" placeholder named after the value, and a `user_principal_name` mapping on such an account bound an "Unknown Device" placeholder named after the UPN (measured 2026-12-09). Preflight checks each positive case's UPN against the identity inventory (`--identities`), and E1 reports such an alert as `unbound-identity`, neither a pass nor a fail.
- An unresolved value binds a placeholder asset named after it: an existing one with that name, or a new one. Placeholders are not removed: `dl-*` test placeholders went from 218 to 230 over one day of proof runs.
- **In a proof,** a different real asset per case makes the bound asset name the case that fired, so A3 is read from the alert itself.
- **Check the binding on the proof alert**, not the create response: the scorer's E1 check compares the alert's first resource with the positive case's endpoint.

## Investigability check (L10)

- The proof alert opens to a record that shows the seeded entity, either on the alert or one query away using the join keys.
- If the analyst would have to rerun the rule body to find the entity, add the column to the group-by or the mapping.
