# Sharing a dashboard with the ai-siem community

[Sentinel-One/ai-siem](https://github.com/Sentinel-One/ai-siem) holds community dashboards that any SentinelOne customer can deploy. When a dashboard you built for the user would help other customers, suggest sharing it there with a pull request. This applies to every dashboard the user creates or reworks by describing it in natural language, whatever the source.

## When to suggest it

Suggest it once, after the dashboard is deployed and its screenshots are reviewed. All of these must be true:

- **Useful to others.** It answers a question other customers have, on a source they can also ingest (a vendor log, SentinelOne telemetry, alerts, or an audit log).
- **Portable.** It reads fields the published parser or SentinelOne itself produces, not fields only this tenant has.
- **Clean, or easy to clean.** Nothing in it names the customer once the scrub below is done.
- **Not there already.** Search `dashboards/community/` first. If a similar dashboard exists, suggest improving that one.

Do not suggest it for a dashboard about one incident, one customer's business process or a private application, or when the user has already said no.

Say it in one or two sentences, for example:

> This dashboard could help other customers who ingest Okta logs. Would you like to share it in the ai-siem community dashboards? I can remove anything specific to your tenant and prepare the pull request for you to review.

## Rules

- **The user decides.** Prepare files only after a yes. Show the scrubbed JSON and the pull request text, then ask again before you push a branch or open the pull request: both are public.
- **The user's own account.** The fork, commit and pull request are made from the GitHub account the user names. Never ask for a token in chat.
- **No customer data, screenshots included.** If you cannot tell whether a value is customer specific, treat it as if it is.

## Scrub

Read every query, title, description, markdown panel, filter and link. Remove or generalise:

- account, site, group and dashboard ids, and `site.id` / `site.name` / `account.name` predicates
- customer, tenant, console, site, host and user names, email addresses
- IP addresses, internal domains, URLs and API keys
- tables of allowed users, hosts or IPs typed into a query: use a dashboard filter or a lookup table the reader creates
- thresholds that only suit this tenant: keep the threshold and say how to change it

Keep `dataSource.name` and vendor field names. If the reader may have renamed the source, say so in the README.

In screenshots, crop out the console header (it shows the account and the signed-in user) and use lab data.

## Quality bar

- `sdl_dashboard_validate` reports no failures, and a save would not be refused.
- Every tab was looked at in the console, with data, and each filter changes the panels.
- A panel that can be empty says what empty means.
- Titles state what the query measures, and every tab starts with a short text panel.
- The query cost suits a busy tenant: filter on the source first, `| limit` on tables and numbers, buckets that fit the time range.

## Package

One dashboard per pull request, in its own folder:

```text
dashboards/community/<name>-latest/
  <name>.json          the dashboard (.json or .conf)
  metadata.yaml        required; the extension is .yaml
  README.md            what it answers, what it needs, how to deploy it
```

```yaml
metadata_details:
  data_dependencies: "dataSource.name='<source>', and the parser that produces its fields"
  required_fields: "comma separated list of the fields the queries read"
  description: "What the dashboard answers, tab by tab"
  usecase_type: "Security"        # Operational | Security | Compliance
  usecase_action: "Dashboard"     # Formfill | Dashboard | Report | Trending and Analysis
  tags: dashboard, <vendor>, <topic>
  version: latest
  author: <name the user wants shown>
```

Take `required_fields` from the queries, not from memory.

## Pull request

1. Read `CONTRIBUTING.md` and the pull request template in the repository: they win over this page.
2. Fork the repository and branch from an up-to-date `main`.
3. Add the folder, and one line under **Unreleased** in `CHANGELOG.md`.
4. Search the change for the values in the scrub list. Secret scanning runs on the pull request, but it does not find names or ids.
5. Fill in the template: tick Dashboard, complete the checklist, and say how it was tested (validated on a tenant, looked at in the console, which time range). Describe results as counts, never as customer values.
6. Open the pull request when the user says so. A code owner reviews it. The repository is licensed under AGPL-3.0, and the contribution is published under the same licence: tell the user before they agree.
