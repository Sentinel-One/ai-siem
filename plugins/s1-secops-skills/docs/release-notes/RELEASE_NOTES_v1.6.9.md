## secops-mcps image 1.6.9

Image **1.6.9** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.6.9. It brings Case Management in full, Data Lake tables over REST and the
Management Console API references for S-26.4.2. Plugin `s1-secops-skills` 1.4.12 uses them in the
investigation, automation and onboarding skills.

### MCP server

- **Case Management, end to end.** Three new tools: `case_files` uploads, lists, downloads,
  updates and deletes evidence files on a case; `case_watchers` manages who follows a case; and
  `case_assets` adds or removes inventory assets. `case_create` opens an empty case, or a case at
  account level that can hold alerts from several sites. Tasks can be In progress, notes can be
  edited and deleted, and notes and messages can mention users. The collaboration space supports
  edit, delete, pin, reactions, threads and search. `case_get` returns the case level, grouping,
  files and pinned messages, and `case_for_alert` looks up the cases of up to 100 alerts at once.
- **Data Lake tables.** Eight `sdl_datatable_*` tools list, read, create, replace, update and
  delete tables through `/sdl/v2/api/datatables`, from rows or a CSV or JSON file. PowerQuery
  reads them with `| dataset` and `| lookup`.
- **More of the API.** The `s1_api_*` tools accept `/sdl/v2/api/` paths, and `dac_export` takes
  the console's export filters.
- **Read-only mode** lets the read actions of `case_files`, `case_watchers` and
  `case_post_message` run and refuses the rest.
- **Safer local files.** Files the server reads to send to the console are refused when they sit
  in an application data folder (`Library`, `AppData`, `Keychains`), as well as in dot folders.

### Skills (plugin 1.4.12)

- **mgmt-console-api:** references rebuilt from the S-26.4.2 specification (834 operations in 120
  tags), with `describe_endpoint.py` for one operation's parameters and body, and a fuller Case
  Management reference.
- **soc-investigator:** reads a case's pinned messages and files before the verdict, handles
  account-level cases across sites, and opens the report with a Case block.
- **hyperautomation:** a workflow can trigger when a case is created.
- **sdl-solutions:** Case Management onboarding offers account-level cases and a default assignee.
- **threat-hunter:** CVE ranking can run through the SentinelOne hosted MCP server.

### Security

- **Base image unchanged:** the distroless Node 24 build already pinned is still the current one.
- **Scan result:** no critical or high findings in Docker Scout or Trivy, and no finding of any
  severity has a fix available.

### Upgrade

Install the 1.6.9 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.9   # add --read-write if you use write access
```

Install plugin 1.4.12 again, then quit and reopen Claude Desktop. Credentials, profiles, output
folders and read-only mode carry over. Details, including Windows:
[upgrading.md](../upgrading.md#168-to-169-plugin-1412).
