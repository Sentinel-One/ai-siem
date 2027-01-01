# Cross-source evidence contract (dl-evidence-link/1)

An evidence link is a proposed relationship between two source records. `scripts/dl_profile.py link link.json` evaluates it offline. Input has `schema`, `kind`, `basis`, optional `leftKey` and `rightKey`, and `evidence`. The evidence names status, reference, scope, both sources, observation date, expiry, and any mapping or session reference. The script returns the exact relation and whether the stronger claim can be asserted; it does not query a tenant.

| Kind | Strong claim requires | Weaker observation remains |
|---|---|---|
| identity | Same verified stable key, or a cited verified mapping between different keys | Email/name alias is `IDENTITY_ALIAS`, not same identity |
| device | Same verified stable device key | Association to an account or network address is `ASSOCIATED_DEVICE` |
| document | Same verified object/document ID | Similar title or path is `SIMILAR_DOCUMENT` |
| session | Same verified session ID | Nearby **event** times with verified clock semantics (`clockVerified: true`) and an explicit `maxSkewSeconds` are `EVENT_TIME_PROXIMITY`; ingestion times cannot establish order or a session |
| initiation | Independent interactive-session evidence | Delegated application activity is `APPLICATION_ON_BEHALF_OF`; user field or app name alone leaves initiation unknown |
| outcome | Verified receipt evidence can support an observed receipt | An access/download/share log is `OBSERVED_EVENT`, not possession or exfiltration by a person |

Strong links need unexpired OBSERVED evidence. An exact-key basis also requires equal nonempty keys. A verified mapping requires a mapping reference. Human initiation requires an independent source and session reference. A receipt requires a receipt reference. Weak relations remain leads even when their underlying event is observed. Unknown or conflicting attribution remains unknown. Evidence from sources sharing one egress or logging pipeline is not independent corroboration.

When forming a detection, write each hop's identity, device, document, session and time basis in the spec limitations or packet. Do not use a weak link as an equality join. Require two independent sources for a person-level conclusion. Keep event-time correlation window, ingestion latency and query lookback separate. A matched query, an emitted monitor event, and an alert are separate evidence levels.

Example link:

```json
{"schema":"dl-evidence-link/1","kind":"identity","basis":"alias",
 "leftKey":"analyst@example.invalid","rightKey":"analyst",
 "evidence":{"status":"REPORTED","ref":"sanitized inventory","scope":"example","expiresAt":"2027-01-01"}}
```

The result is `UNVERIFIED_IDENTITY_ALIAS` with `canAssert: false`. A tenant observation of the alias would label the observation `IDENTITY_ALIAS`, still with `canAssert: false`.
