# Remote edition: deploy to a cloud

Three kits deploy the remote (HTTP) edition of s1-secops-mcp to a managed container service, with one script each. The cloud provides the HTTPS address and certificate, the secret store, health checks and log collection; the kit wires them together and keeps the server read-only. Use a kit when a team, or Copilot Studio, should reach the server without anyone's laptop staying on.

To run the server on a host you manage instead, see [self-hosting-reverse-proxy.md](self-hosting-reverse-proxy.md). For one person on one machine, see [remote-install.md](remote-install.md).

## Which cloud

| | Azure | AWS | Google Cloud |
|---|---|---|---|
| Service | Container Apps | ECS on Fargate, behind an Application Load Balancer | Cloud Run |
| Address and TLS | `https://<app>.<unique-id>.<region>.azurecontainerapps.io`, managed certificate | Your host name, for example `https://mcp.example.com`, with a certificate from AWS Certificate Manager | `https://<name>-<project-number>.<region>.run.app`, managed certificate |
| Secrets | Key Vault, read by a managed identity | Secrets Manager, read only by the task execution role | Secret Manager, read only by the service's own service account, pinned to exact versions |
| Image registry and build | Container Registry, built with ACR Tasks (or `--local-build`) | ECR, built locally with Docker Buildx | Artifact Registry, built with Cloud Build (or `--local-build`) |
| Idle behaviour | One replica always running | One task always running | Scales to zero; `--warm` keeps one instance |
| Request time limit | 240 seconds at the front door | 330-second load balancer idle timeout | 360 seconds, above the server's own 300 |
| Default region | `eastus` | Your CLI's region, else `us-east-1` | `us-central1` |
| Kit README | [deploy/azure](../../../mcp/deploy/azure/README.md) | [deploy/aws](../../../mcp/deploy/aws/README.md) | [deploy/gcp](../../../mcp/deploy/gcp/README.md) |

Pick the cloud your organisation already runs and governs. If none is set, Cloud Run is the cheapest while idle, AWS gives you your own host name from the start, and Azure keeps everything in the Microsoft tenant that also runs Copilot Studio and Entra ID.

## What each kit creates

Every resource carries the name prefix (`s1-secops-mcp` unless you pass `--name`) and the kit's tags or labels. Each script changes and deletes only resources that carry them, and stops if a resource with one of its names exists without them.

| Kit | Resources |
|---|---|
| Azure | A resource group; Key Vault with the secrets; a Basic container registry and the image; a user-assigned managed identity with Key Vault Secrets User and AcrPull; a Log Analytics workspace (30 days); a Container Apps environment and the app with external HTTPS ingress. With the write-once copy, a separate audit resource group with a storage account |
| AWS | An ECR repository; the Secrets Manager secrets; a CloudFormation stack with a VPC (two public subnets, no NAT gateway), two security groups, the load balancer, an ACM certificate and a Route 53 record (with `--hosted-zone-id`), the ECS cluster, task definition and service, a CloudWatch log group (30 days) and the task execution role. With the write-once copy, an S3 bucket with Object Lock and a Firehose stream |
| Google Cloud | The Cloud Run service; a runtime service account that can read only its secrets; the Secret Manager secrets; an Artifact Registry repository; a build bucket and build service account (unless `--local-build`). With the write-once copy, an audit bucket with a retention policy and a Cloud Logging sink. No project-level roles are granted |

The kit READMEs list every resource, name and permission.

## Prerequisites

All three need:

- The cloud's CLI, signed in, with rights to create the resources above (each README lists the roles).
- `curl` and `openssl`; Docker with Buildx for the AWS kit and for `--local-build`.
- A SentinelOne console API token for a service user with a read-only role, scoped to the accounts or sites the agent should see.
- For the audit trail in AI SIEM (on by default): the ingest URL of your region, `https://ingest.<region>.sentinelone.net`, and an SDL Log Write Key minted in a site of its own ([Setting up AI SIEM](audit-trail.md#setting-up-ai-siem)). Or pass `--no-audit-siem`.
- For Okta authentication: the setup in [identity-providers.md](identity-providers.md#okta).
- For Entra ID authentication: the two app registrations in [copilot-studio.md](copilot-studio.md#entra-id-app-registrations-oauth-20).

AWS also needs a host name and either a Route 53 public hosted zone for it (`--hosted-zone-id`) or an issued ACM certificate (`--certificate-arn`). Google Cloud needs a project with billing turned on (`--project`).

## Security

Decide these before you deploy. How the server protects your tenant, and its known limits, are in [remote-security.md](remote-security.md).

| Control | Default | More |
|---|---|---|
| Who may call | An access key that `up` makes. Entra ID or Okta sign-in for a team | [Authentication](#authentication) |
| What they may do | Read-only. Write is a separate step, for the groups you name | [Write access](remote-security.md#write-access) |
| What the server can reach | The role and scope of the console token you give it | [Prerequisites](#prerequisites) |
| Where secrets are kept | The cloud's secret store, never on a command line or in the image | [What each kit creates](#what-each-kit-creates) |
| What is recorded | Every tool call, in the cloud's logs and in AI SIEM | [Audit trail](#audit-trail) |

### Authentication

For a team, use Entra ID or Okta: each person signs in, access follows their group, and the audit trail records who made each call. An access key is shared by whoever holds it, so use it for a trial or a single client. Set up the directory before you deploy, because `up` needs its values.

| Choice | Kit option | Clients |
|---|---|---|
| Access key | `--auth bearer` (the default in every kit). `up` makes the key; `key` prints it; rotate it with the kit's rotation steps | Copilot Studio with API key, header `x-api-key`; VS Code, the Copilot CLI, Codex, Grok Build and [Grok on the web](grok.md#grok-on-the-web) with `Authorization: Bearer` |
| Entra ID | `--auth entra` with `--entra-tenant-id`, `--entra-audience`, and `--entra-client-ids` or `--entra-roles` (`--entra-scopes` defaults to `mcp.access`) | Copilot Studio with OAuth 2.0 (Manual); each user signs in |
| Okta | `--auth okta` with `--okta-issuer`, `--okta-audience`, and `--okta-client-ids` or `--okta-read-groups` (`--okta-scopes` defaults to `mcp.access`) | Clients that sign in with OAuth 2.0, such as [Gemini](gemini.md) and [ChatGPT](chatgpt.md#chatgpt-on-the-web) on the web, [Codex](chatgpt.md#use-a-team-server-instead) and [Grok Build](grok.md#use-a-team-server-instead); each user signs in |

With Entra ID and Okta you can give one group read-only access and another read-write: add `--entra-write-roles` or `--okta-write-groups`. Steps: [identity-providers.md](identity-providers.md).

The server refuses to start in Entra ID mode without an allowed client id or a required app role, so a token from any other app in the directory is never accepted. In Okta mode it needs an allowed client id or a read group. Settings: [remote-configuration.md](remote-configuration.md#caller-authentication).

### Audit trail

The server records every tool call: who made it, which tool, and the result.

Every kit sets `MCP_AUDIT_CLOUD` for its cloud and, by default, `MCP_AUDIT_SIEM=on`, so the server does not start without a valid ingest URL and Log Write Key. The kits never set `S1_HEC_TOKEN`, so a caller cannot use the ingest tools to write rows that look like audit records.

| Copy | Where | Option |
|---|---|---|
| Standard output | Log Analytics (Azure), CloudWatch Logs (AWS), Cloud Logging (Google Cloud) | Always |
| AI SIEM over HEC | The site of the Log Write Key, as `dataSource.name='SelfHosted SecOps MCP Audit Logs'` | On by default; `--no-audit-siem` turns it off |
| Write-once copy | Blob Storage with a retention policy (Azure), S3 with Object Lock (AWS), Cloud Storage with a retention policy (Google Cloud) | `--audit-worm-days N`; starts unlocked so you can test and remove it; `--audit-worm-lock` locks it, which cannot be undone |

The cloud's own log routing writes the write-once copy, not the server, so the server's identity cannot change or delete it. The Google Cloud kit also sets `MCP_AUDIT_DELIVERY=sync`, because Cloud Run gives an instance CPU only while it handles a request. Records, queries and the verifier are in [audit-trail.md](audit-trail.md); each kit's write-once details are in its README ([Azure](../../../mcp/deploy/azure/README.md#write-once-copy), [AWS](../../../mcp/deploy/aws/README.md#write-once-copy), [Google Cloud](../../../mcp/deploy/gcp/README.md#write-once-copy-in-cloud-storage)).

## Commands

Run from the repository root. Give the console URL and audit ingest URL in the environment; each script asks for the token and the Log Write Key without echoing them, or reads `S1_CONSOLE_API_TOKEN` and `MCP_AUDIT_HEC_TOKEN`. `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY` and `S1_SCOPE` are optional.

```bash
export S1_CONSOLE_URL=https://<console>.sentinelone.net
export MCP_AUDIT_HEC_URL=https://ingest.<region>.sentinelone.net

mcp/deploy/azure/deploy.sh up --location eastus
mcp/deploy/aws/deploy.sh up --domain mcp.example.com --hosted-zone-id <hosted-zone-id>
mcp/deploy/gcp/deploy.sh up --project <project-id>
```

With sign-in through Okta, add the values from [identity-providers.md](identity-providers.md#okta). The options are the same on every cloud:

```bash
mcp/deploy/gcp/deploy.sh up --project <project-id> --auth okta \
  --okta-issuer https://<okta domain>/oauth2/default --okta-audience <audience> \
  --okta-client-ids <client id> \
  --okta-read-groups "SecOps MCP Readers" --okta-write-groups "SecOps MCP Writers"
```

| Command | What it does |
|---|---|
| `up` | Creates or updates everything, builds and pushes the image, stores the secrets, deploys and prints the server URL, ending in `/mcp`. Azure and Google Cloud also run the checks; on AWS, run `status` next. Safe to run again: settings you leave out keep their deployed values. AWS asks before it changes who can reach the server or what it may do. Azure and Google Cloud ask only before some audit changes, so check `--auth` and the read-only option before you run them |
| `status` | Runs the checks from [Check it](self-hosting-reverse-proxy.md#check-it) against the deployment, plus the state of the audit trail's delivery to AI SIEM. Exits non-zero if a check fails |
| `key` | Prints the access key (bearer mode) from the secret store, for pasting into a client |
| `down` | Deletes what `up` created. Keeps the write-once audit copy unless you pass `--delete-audit-worm`. Asks for confirmation unless you pass `--yes` |
| `leftovers` | Lists anything that still carries the kit's names or tags, such as soft-deleted vaults, kept audit copies or validation records. On Azure and Google Cloud it exits non-zero when it finds any; on AWS, read the output |

Add `--dry-run` to any command to print the cloud commands instead of running them. Secret values are never printed. Common options across the kits: `--name`, `--size` (`small` or `medium`), `--auth`, and the read-only setting (`--read-only false` on Azure and AWS, `--read-write` on Google Cloud). Each README has the full option table.

## Cost

Estimates at list prices for the default size in each kit's reference region, without the write-once copy. Prices change and differ by region and agreement: each README shows its sources and the per-item breakdown.

| Kit | Per day | Main items |
|---|---|---|
| Azure | About $0.56 to $1.47, before the Container Apps free grant | The container replica (billed at the idle rate between requests) and the Basic registry |
| AWS | About $1.55 to $1.75 | The Fargate task, the load balancer and its public addresses |
| Google Cloud | About $0.01 to $0.02 while idle, plus about $0.10 per hour of request handling; `--warm` adds about $0.43 | Request handling time, after the monthly free tier |

The write-once copy adds well under a cent a day at a few thousand calls a day in every kit. AI SIEM ingest and retention are billed under your SentinelOne licence.

## Connect the clients

The `up` output gives the server URL; `key` gives the access key.

- **Copilot Studio:** follow [copilot-studio.md](copilot-studio.md) with that URL. On AWS, Copilot Studio calls from Microsoft's cloud, so it needs `--scheme internet-facing` and an `--allowed-cidr` that admits it.
- **Gemini web app:** follow [gemini.md](gemini.md) with that URL. Use `--auth okta`.
- **ChatGPT and Grok on the web:** follow [chatgpt.md](chatgpt.md#chatgpt-on-the-web) or [grok.md](grok.md#grok-on-the-web) with that URL. ChatGPT needs `--auth okta`, and Grok needs `--auth bearer`. Both call from the internet, so on AWS they need `--scheme internet-facing` and an `--allowed-cidr` that admits them.
- **Codex and Grok Build:** follow [chatgpt.md](chatgpt.md#use-a-team-server-instead) or [grok.md](grok.md#use-a-team-server-instead), with Okta sign-in or the access key.
- **VS Code and Copilot CLI:** add the URL and key to `~/.copilot/mcp-config.json` or `.vscode/mcp.json`, as [Connect the clients](self-hosting-reverse-proxy.md#connect-the-clients) shows.

## Upgrade

From a checkout of the new version, run `up` again with the same `--name` (and on Google Cloud the same `--project`). It builds the new image, deploys it and keeps your other settings. Then update the Copilot Studio agent, or the skills in Gemini or ChatGPT: see [upgrading.md](upgrading.md#remote-edition).

## Tear down

The resources cost money until you remove them. Run `down`, then `leftovers`, with the same `--name` and region (and `--project` on Google Cloud). Then remove the connector from each client, and revoke the console API token and the Log Write Key.

## Troubleshooting

Run `status` first: it names the check that fails. Problems and fixes for each cloud are in the kit README: [Azure](../../../mcp/deploy/azure/README.md#troubleshooting), [AWS](../../../mcp/deploy/aws/README.md#troubleshooting) and [Google Cloud](../../../mcp/deploy/gcp/README.md#check-it).

## License

Running the server for people outside your organisation means offering them its source (AGPL-3.0 section 13): see [LICENSE](../../../LICENSE).
