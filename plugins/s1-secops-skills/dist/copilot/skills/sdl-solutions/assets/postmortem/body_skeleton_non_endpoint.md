# Executive summary

TODO: Give the incident verdict, confidence and observed business impact. Name the affected identities, applications, cloud resources or network segments. State when the incident began, what responders contained, what remains exposed and which decisions the reader needs to make.

# Scope, sources and method

TODO: Identify the tenant, the Data Lake sources used (from the source inventory query), their vendors and categories, and the UTC collection windows. Record each source's retention, clock offset and ingestion gaps, and any source that was expected but absent. Explain how record IDs and timestamps support the findings and point to Annex Q for the queries.

# Sequence of events

TODO: Build a UTC timeline with time, source, actor or role, event and record reference. Distinguish adversary activity, responder actions, application activity and unknown actors. Identify the field that links records across sources (account, session, request ID, source address or resource ID) and mark any inferred links.

# Findings by identity, application or resource

TODO: For each affected identity, application, cloud resource or network segment, give a verdict and confidence, the furthest activity supported by evidence, and the checks that returned nothing. Identify which data or access was affected and where impact is unknown. If endpoints were involved, name them and say whether endpoint telemetry was collected.

# Detection and response

TODO: Compare first observed activity, detection, alert, acknowledgement and containment times. Record the detection rules, log sources and response settings in effect at the time, and which records each rule matched. Identify any setting or timing that could only be reconstructed later.

# Post-mortem controls analysis

TODO: Examine identity, access, network, cloud configuration, logging and escalation controls. For each material control, give its intended behavior, observed behavior, contributing conditions and evidence.

# Recommendations

TODO: For each action, specify priority, accountable role, target date, verification procedure and acceptance criteria. Link it to the finding it addresses. For a new detection or log source, record the test population, review window and expected alert volume.

# Indicators

TODO: List each indicator's type, value, source, first and last observation in UTC, and record reference. Include the threat-intelligence source, lookup date and verdict. Distinguish incident-specific indicators from common infrastructure.

# Limits and open questions

TODO: State each unresolved question, the missing source or record, its effect on the verdict and the role that can obtain it. Identify the verification step that would close each question and any retention deadline.
