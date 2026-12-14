## secops-mcps image 1.6.8

Image **1.6.8** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.6.8. It makes PowerQuery runs more resilient on busy tenants. Plugin
`s1-secops-skills` 1.4.11 now picks the right user field on sources where the usual one holds
almost no distinct values.

### MCP server

- **PowerQuery retries the errors a busy tenant returns.** `powerquery_run` retries a launch that
  fails with a throttling message, and retries an empty 403 on launch once. A plain 500 is still
  returned at once, because that is how an invalid query fails. A query that expires while it is
  being polled is relaunched up to four times with a growing pause, instead of once.

### Skills (plugin 1.4.11)

- **Threat Hunter picks a better user field.** Building the hunt registry now also counts the
  distinct values of each user, host and IP field on every source. A field that holds a single
  value, or far fewer values than another field for the same thing, is used only when nothing
  better is populated. On cloud audit logs where most activity comes from assumed roles, user
  based hunts now group by the role ARN or user id instead of a generic name, so one name no longer
  stands for many principals. Rebuild the hunt registry once after upgrading.

### Security

- **Base image unchanged:** the distroless Node 24 build already pinned is still the current one.
- **Scan result:** no critical or high findings in Docker Scout or Trivy, and no finding of any
  severity has a fix available.

### Upgrade

Install the 1.6.8 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.8   # add --read-write if you use write access
```

Install plugin 1.4.11 again, then quit and reopen Claude Desktop. Credentials, profiles, output
folders and read-only mode carry over. Details, including Windows:
[upgrading.md](../upgrading.md#167-to-168-plugin-1411).
