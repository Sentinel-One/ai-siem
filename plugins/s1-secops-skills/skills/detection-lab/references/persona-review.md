# Persona review and certification (L10)

Before anything is deployed, review the packet from `dl_packet.py` through four
lenses. Write one line per lens: concern, then verdict (accept, change, reject).

| Persona | Asks |
|---|---|
| CISO | Which risk does this reduce, and is the ATT&CK mapping honest? Is the severity defensible to an auditor? |
| Application or platform owner | Will legitimate work trip it? Are the false positives and exclusions acceptable to my team? |
| Principal SOC analyst | Can I triage the alert in minutes from the entities it carries? Can I replay the logic? What would the attacker do next, and do we see that? |
| SOC leader | What is the projected notification volume, and who owns the rule and its tuning? |

## Certification

`dl_packet.py` refuses CERTIFIED unless every one of these holds:

- lint has no errors and the payload is valid for its type;
- the alert proof verdict is PROVEN, with a UAM alert id;
- every EXECUTED ledger stage has a citation.

When the packet certifies, its L10 stage reads EXECUTED and cites the basis
(the verdict and a UAM alert id); otherwise L10 stays PENDING. A Caveats list
sits next to CERTIFIED: licence not stated, backtest source events under 100
(noise unmeasured), each of the spec's `limitations`, simulated evidence, and
UNTESTED-ON-REAL-DATA when the spec sets `untestedOnRealData`. The packet's
query reads UNTESTED unless a query id or an alert id backs it.

`PROVEN_WITH_LIMITATIONS` means at least one check was unknown, for example
the rule type does not put the seeded principal on the alert. Certification
then needs the analyst to state why the unknown check does not matter.

Readiness grades:

- **AUTO**: certified, no type override.
- **ASSISTED**: valid and linted, but not certified.
- **MANUAL**: does not lint or build.
