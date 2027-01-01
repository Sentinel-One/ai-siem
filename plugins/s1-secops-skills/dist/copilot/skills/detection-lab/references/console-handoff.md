# Console handoff (read-only mode)

When s1-secops-mcp is read-only, or the user does not want the skill to write,
hand over the work instead of deploying it:

- the payload JSON from `dl_payload.py`;
- the review packet from `dl_packet.py --md`;
- the field-by-field values below, so a person can create the rule in the console.

## Fields per type

| Console section | Single event | Scheduled | Correlation | First Seen |
|---|---|---|---|---|
| Condition | query (`s1ql`) | query, lookback, run interval, threshold | sub-queries, matches required, window, order, entity | query, tracked fields, window |
| Configuration | name, description (with the ATT&CK footer), severity | same, plus entity mappings | same | same |
| Actions | mitigation if needed, otherwise alert only | alert only (mitigation is not allowed) | mitigation if needed, otherwise alert only | alert only (quarantine is rejected) |

## After someone else creates it

Ask for the rule id. Then:

- read it back with `GET /cloud-detection/rules?isLegacy=false&ids=<id>`;
- compare it with the payload;
- run the alert proof against it with a proof tag. When the live rule cannot be scoped to a tag, use a duplicated draft.
