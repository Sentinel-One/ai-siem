# Executive summary

TODO: Give the hunt's verdict in two or three sentences: whether any finding is an incident, the highest confidence reached and the entities involved. State the window, how many hunts ran against how many sources, how many entities earned a deep look, and the one or two decisions the reader needs to make. If nothing was found, say so plainly and state how much of ATT&CK the tenant's logs could cover (Annex C).

# Scope, sources and method

TODO: Identify the tenant scope, the UTC window and the hunt mode (quick, standard, deep or threat-led). List the Data Lake sources hunted with their source family and event volume, and any expected source that was absent or silent. Describe the tiers that ran: the Tier 0 baseline queries, the Tier 1 targeted queries and the Tier 2 DFIR queries, with the query counts and how many queries failed or were truncated. Point to Annex C for coverage and Annex Q for every query.

# Findings

TODO: For each entity group that earned a verdict, give the entity, the verdict and confidence (confirmed, consistent with, suggests, possible, no evidence of), the tactics and techniques observed, the first and last observation in UTC, and the hits behind it by fingerprint. Say what the threat-intelligence lookups returned and which alerts, if any, already covered the activity. Keep observation and inference in separate sentences. List the entity groups closed as benign with the reason.

# Deep dives

TODO: For each entity taken to Tier 2, reconstruct what the DFIR queries showed: process lineage, persistence, credential access, lateral movement, network and identity activity, and the checks that returned nothing. Mark how far along the kill chain the evidence goes and which stages the logs cannot show.

# Threat-led hunting

TODO: Summarise the exploitable CVEs on the tenant's assets by priority (Annex V): how many P1 (CISA KEV or exploited in the wild), P2 and P3, which are new since the last hunt, and the assets most exposed. For each P1 CVE, name the hunts run against the affected assets and their outcome. Separate "no evidence of exploitation" from "the logs cannot show exploitation".

# Coverage and blind spots

TODO: State how many ATT&CK techniques the tenant's logs can observe, how many the library hunted, and which tactics have no runnable hunt. For each blind spot, name the missing source or field and the onboarding or parser change that would close it. Record hunts skipped for budget, failed queries and truncated results, and their effect on the verdict.

# Recommendations

TODO: For each action, give priority, accountable role, target date and how to verify it. Include containment for any confirmed finding, patching or mitigation for P1 CVEs, detections to promote from hunts that found real activity (with the expected alert volume), suppressions to record for benign recurring hits, and log sources to onboard.

# Limits and open questions

TODO: State each unresolved question, the missing source or record, its effect on the verdict and the role that can obtain it. Record baselines that were still cold, sources whose retention is shorter than the window, and any result that was truncated.
