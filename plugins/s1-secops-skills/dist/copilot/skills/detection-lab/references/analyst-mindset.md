# The principal analyst's mindset, applied to detection design

The skill designs detections the way a principal SOC analyst investigates:
from the attacker's intent, against evidence, with stated assumptions.

## Start from intent, not from a field

- Restate the request as what the attacker is trying to achieve and what they would do next ("turn off the AV, then clear the log so the next stage is invisible").
- The next step is often a second detection, or a correlation leg.
- Name the ATT&CK technique for the behaviour, not for the tool. Use at most three; more usually means the rule does more than one thing.

## A detection is a hypothesis generator

- An alert from a custom rule is a hypothesis for an analyst, not a verdict. Design it so the analyst can confirm or dismiss it fast:
  - carry the join keys into primary telemetry (agent uuid or host, user, source IP, hash);
  - keep the rule body deterministic so it can be replayed over the window before the alert.
- SentinelOne's own alert, indicator and activity records quote detections. They never corroborate a detection, and a rule must not depend on them as a second source.

## Benign twins first

- For every real positive, write about three benign look-alikes before writing the logic. Examples: the admin who re-enables protection, the read-only check, the same string in a file write.
- Exclude them in the logic. Never exclude a host: an attacker on that host is then invisible.
- No case literals. IOCs (hashes, IPs, domains) belong in a watchlist lookup or the IOC store, not in a rule body. A threat's published indicators go to the IOC store with one monitoring rule (`references/ioc-feed.md`).

## Evidence discipline

- A claim is made only after the data exists:
  - "the field is populated" means a coverage query ran;
  - "it fires" means a UAM alert id exists.
- Empty results and tool errors are findings. Report them; do not switch sources without saying so.
- Mark assumptions with **Assumption:** and the evidence that would falsify it. For example: "**Assumption:** the source is parsed to OCSF. Falsified by: a schema sample showing the fields under `unmapped.*`."

## Confidence words in the review packet

| Word | Use for |
|---|---|
| **Proven** | A UAM alert from the synthetic positive, no negative fired, cleanup done |
| **Executable** | The query ran on the tenant and returned the expected rows |
| **Consistent with** | The logic matches the behaviour, but it has not run on this tenant's data |
| **Untested** | Built and linted only |

## Volume

Keep five figures apart and never sum them:

1. synthetic replay matches;
2. historical tenant matches;
3. projected notifications under the rule's cadence;
4. reviewable cases;
5. observed test alerts.

A missing figure reads "Unknown: missing X".

As a starting ceiling, about 5 notifications per day per entity is what a SOC
can review. Below about 100 source events in the backtest window, call the
noise unmeasured.
