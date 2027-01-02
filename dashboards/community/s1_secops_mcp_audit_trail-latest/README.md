# S1 SecOps MCP audit trail

A dashboard for the audit trail of a self-hosted [S1 SecOps MCP server](../../../plugins/s1-secops-skills/docs/remote-server.md). It shows where your servers run, who used them, what they did in the console, and what they refused.

| Tab | What it answers |
|---|---|
| **Overview** | How much is my AI doing, through which cloud and sign-in method, and how does it end? |
| **Where it runs** | Which servers do I have, on which version, and which of them can make changes? |
| **Who used it** | Which people, apps and access keys called, when, and how far did each one reach? |
| **What it did** | Which tools ran, what was created, updated or deleted, and what was the target? |
| **What was refused** | Which requests were turned away, why, and is the number rising? |
| **Health and trust** | Is the log complete, and how quickly do the tools answer? |

## What you need

- A self-hosted S1 SecOps MCP server that sends its audit trail to AI SIEM. See [MCP audit trail](../../../plugins/s1-secops-skills/docs/audit-trail.md).
- The dashboard in the scope of the Log Write Key that the server uses.

## Deploy

Create a dashboard in the console and paste `s1_secops_mcp_audit_trail.json` into its JSON editor, or ask an AI client that has the SecOps Skills to deploy the file. If you changed `MCP_AUDIT_DATASOURCE_NAME`, replace `SelfHosted SecOps MCP Audit Logs` in the file first.

The dashboard only reads data. It opens on the last 7 days, and the filters at the top of each tab narrow every panel.
