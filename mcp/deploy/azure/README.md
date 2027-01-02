# Deploy to Azure Container Apps

`deploy.sh` deploys the server to Azure Container Apps in one command: it creates the resource group, Key Vault and registry, builds the image, stores the secrets and deploys `main.bicep`. It also checks the result, prints the API key for a client and removes everything again. The [manual steps](#manual-deployment) further down do the same with `az` commands you run yourself.

The app gets an HTTPS address on `*.azurecontainerapps.io` with a managed certificate. It reads its secrets from Key Vault through a managed identity, accepts requests only for its own host name and keeps the server read-only. Health probes use `/healthz` and `/readyz`.

The server writes an audit record for every MCP request and sends a copy to the AI SIEM over HEC by default. Callers appear as ids, never as names or email addresses. An optional write-once copy goes to Azure Blob Storage. See [Audit trail](#audit-trail).

For what the remote edition is and how clients connect, see [docs/remote-server.md](../../../plugins/s1-secops-skills/docs/remote-server.md). Every server setting is in [docs/remote-configuration.md](../../../plugins/s1-secops-skills/docs/remote-configuration.md), and the security model in [docs/remote-security.md](../../../plugins/s1-secops-skills/docs/remote-security.md).

## Prerequisites

- Azure CLI (`az`), signed in with `az login`, and the `bicep` CLI (otherwise `az bicep build` is used, which installs Bicep on first use).
- `openssl` and `curl`. For `--local-build`, Docker with `buildx`.
- On the subscription: Owner, or Contributor plus User Access Administrator. If an Azure Policy requires purge protection on Key Vaults, see `--purge-protection`. The script and the template create role assignments, and the script registers resource providers that are not registered yet.
- Sign in as a user or as a service principal. A service principal also needs Microsoft Graph permission to read service principals (`Application.Read.All`), because the script looks up its object id. Signing in with a managed identity is not supported.
- A SentinelOne console API token for a service user with a read-only role, limited to the accounts or sites the agent should see (see [remote-security.md](../../../plugins/s1-secops-skills/docs/remote-security.md)).
- For Entra ID authentication instead of an API key: the two app registrations described in [copilot-studio.md](../../../plugins/s1-secops-skills/docs/copilot-studio.md#entra-id-app-registrations-oauth-20).
- For the audit records in the AI SIEM (on unless you pass `--no-audit-siem`): the ingest URL of your region, `https://ingest.<region>.sentinelone.net`, and an SDL Log Write Key. Mint the key in a site that receives only these records, and give that site a Data Retention Add-on that covers your audit policy: without one, third-party data is kept 14 days. See [Audit trail](#audit-trail).
- For the write-once copy (`--audit-worm-days`): nothing beyond the roles above. The script registers `Microsoft.Insights` and `Microsoft.Storage` when they are not registered yet.

## Deploy with the script

From the root of the checkout (in a Sentinel-One/ai-siem checkout the kit is in `mcp/deploy/azure/`; the script finds the checkout's layout itself):

```bash
export S1_CONSOLE_URL=https://<console>.sentinelone.net
export MCP_AUDIT_HEC_URL=https://ingest.<region>.sentinelone.net
mcp/deploy/azure/deploy.sh up --location eastus
```

The script asks for the console API token and the SDL Log Write Key without echoing them (or reads `S1_CONSOLE_API_TOKEN` and `MCP_AUDIT_HEC_TOKEN`). Optional variables: `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY` turn on the threat-intelligence tools, and `S1_SCOPE` sets the default scope (`<accountId>` or `<accountId>:<siteId>`).

When it finishes, it prints the MCP endpoint and runs the checks. It exits with an error if any check fails, even though the app is deployed. Then print the API key for your client:

```bash
mcp/deploy/azure/deploy.sh key
```

Add `--dry-run` to any command to print the `az`, `docker` and `curl` commands it would run, without running them. Secret values are never printed.

### Commands

| Command | What it does |
|---|---|
| `up` | Creates or updates everything, builds and pushes the image, writes the secrets, deploys `main.bicep`, waits for `/readyz` and runs the checks. Safe to run again: see [Running up again](#running-up-again) |
| `status` | Runs the four checks from [self-hosting-reverse-proxy.md](../../../plugins/s1-secops-skills/docs/self-hosting-reverse-proxy.md#check-it) against the app, plus a 1 MiB request body check, and prints PASS, FAIL or SKIP for each. Check 6 reports the state of the audit records' way to the AI SIEM (see [Checking the audit trail](#checking-the-audit-trail)). Exits 1 if any check fails |
| `key` | Prints the API key (bearer mode) from Key Vault, for pasting into a client. In Entra ID mode there is no key, and it says so |
| `down` | Deletes the environment's diagnostic settings, force-deletes the Log Analytics workspace, deletes the resource group and everything in it, removes the role assignments left on the vault and registry, and purges the Key Vault (a vault with purge protection stays soft-deleted until its retention ends). Keeps the write-once audit copy unless you pass `--delete-audit-worm`. Asks you to type the group name unless you pass `--yes` |
| `leftovers` | Lists resource groups, resources, role assignments, diagnostic settings, soft-deleted Key Vaults and soft-deleted workspaces that carry the script's names or tags, and the state of the write-once audit copy. Exits 2 when it finds any |

`up` and `down` only act on resource groups (`<prefix>-rg` and `<prefix>-audit-rg`) that carry the tags `s1-secops-kit=azure` and `s1-secops-name=<prefix>`. `up` sets them when it creates a group. If a group with the same name exists without those tags, `up` stops without changing anything and `down` leaves that group alone; choose another `--name`. A failed lookup, such as a permission error while checking whether a resource exists, also stops the script instead of being read as "not there".

### Options

| Option | Default | Meaning |
|---|---|---|
| `--name` | `s1-secops-mcp` (or `S1_MCP_NAME`) | Prefix for every resource. Up to 28 lower case letters, digits and hyphens |
| `--location` | `eastus` (or `AZURE_LOCATION`) | Region for a new deployment. An existing deployment stays in its region |
| `--subscription` | the CLI's current subscription (or `AZURE_SUBSCRIPTION_ID`) | Passed to every subscription-level `az` command. The CLI's defaults are never changed |
| `--auth` | `bearer` (or `MCP_AUTH`) | `bearer` (API key), `entra` or `okta` |
| `--entra-tenant-id`, `--entra-audience`, `--entra-scopes`, `--entra-client-ids`, `--entra-roles` | the subscription's tenant, none, `mcp.access`, none, none | Entra ID settings, as in the [parameters](#parameters). `entra` needs the audience and either client ids or roles. With roles and no client ids, no scope is required by default, so every token must carry the app role |
| `--okta-issuer`, `--okta-audience`, `--okta-scopes`, `--okta-client-ids`, `--okta-read-groups`, `--okta-groups-claim` | none, none, `mcp.access`, none, none, `groups` | Okta settings. `okta` needs the issuer, the audience and either client ids or read groups ([setup](../../../plugins/s1-secops-skills/docs/identity-providers.md#okta)) |
| `--entra-write-roles`, `--okta-write-groups` | none | The app roles or Okta groups that may make changes with `--read-only false`. Other callers stay read-only ([read-only and read-write groups](../../../plugins/s1-secops-skills/docs/identity-providers.md)) |
| `--read-only` | `true` | Keep the server read-only. With `false`, every accepted caller may write when you use an access key, or Entra ID without `--entra-write-roles`: the kit sets `MCP_ALLOW_ALL_CALLERS_WRITE=true`. Okta needs `--okta-write-groups`. Use `false` only with a console token whose role allows exactly the intended writes; see [Write access](../../../plugins/s1-secops-skills/docs/remote-security.md#write-access) |
| `--skill-scripts` | `true` | Offer the skill script tools |
| `--tools` | all | Offer only these tools, comma separated |
| `--s1-scope` | none (or `S1_SCOPE`) | Default scope, `<accountId>` or `<accountId>:<siteId>` |
| `--size` | `small` | Container size |
| `--max-replicas` | `3` | 1 to 10 |
| `--local-build`, `--acr-build` | ACR Tasks | Build with `docker buildx` (linux/amd64) on your machine and push, or with `az acr build`. `up` switches to a local build on its own when the subscription does not allow ACR Tasks and Docker is installed |
| `--purge-protection` | off | Create the Key Vault with purge protection (`--enable-purge-protection true`), for subscriptions where an Azure Policy such as "Key vaults should have deletion protection enabled" denies a vault without it. Without the option, `up` does the same on its own when Azure refuses the vault with `RequestDisallowedByPolicy`. Purge protection cannot be turned off: `down` leaves such a vault soft-deleted until its 7-day retention ends; `up` with the same `--name` in that time recovers it |
| `--keep-secrets` | off | Keep the console URL and token in the vault and ignore `S1_CONSOLE_URL` and `S1_CONSOLE_API_TOKEN` |
| `--rotate-key` | off | Generate a new API key and restart the app. Clients need the new key afterwards |
| `--audit-siem`, `--no-audit-siem` | on | Send the audit records to the AI SIEM over HEC, or keep them only in the app's logs (and the write-once copy, when it is on). Turning it off asks you to type `off` |
| `--audit-hec-url` | `MCP_AUDIT_HEC_URL`, then the deployed value, then `S1_HEC_INGEST_URL` | AI SIEM ingest URL, `https://ingest.<region>.sentinelone.net`: `https://`, a host name and an optional port, nothing else. `S1_HEC_INGEST_URL` is used only when the app has no audit URL yet. The first `up` asks for it in a terminal |
| `--audit-fail-mode` | `open` | What the server does when the AI SIEM does not acknowledge audit records: `open` keeps serving and records the gap, `closed-write` runs a write tool only after its audit record is acknowledged, `closed-all` does that for every tool call and resource read. `closed-write` and `closed-all` need the AI SIEM copy on, because nothing else acknowledges a record: `up` refuses them with `--no-audit-siem`, so pass `--audit-fail-mode open` when you turn the AI SIEM copy off |
| `--audit-worm-days` | `0` (no copy) | Keep a write-once copy of the app's console output, audit records included, for this many days (1 to 146000). `0` stops the copy and keeps what it holds. See [Write-once copy](#write-once-copy) |
| `--audit-worm-lock` | off | Lock the retention policy of the write-once copy. This cannot be undone. Asks you to type the prefix |
| `--delete-audit-worm` | off | `down`: also delete the write-once copy, unless its retention policy is locked |
| `--url` | looked up | `status`: check this `https://` base URL. Other schemes are refused, because the API key is sent to it |
| `--yes` | off | `down`: skip the confirmation. `up`: skip the confirmations of `--no-audit-siem` and `--audit-worm-lock` |

Pass an empty value (`''`) to `--entra-scopes`, `--entra-client-ids`, `--entra-roles`, `--entra-write-roles`, `--okta-client-ids`, `--okta-read-groups`, `--okta-write-groups`, `--tools` or `--s1-scope` to clear a setting.

`status` reads the API key from Key Vault. To use another credential, put it in `MCP_STATUS_TOKEN`: with Entra ID or Okta, an access token for the server. Without a credential, the checks that need one are skipped.

### Running up again

`up` reads the settings of the deployed app and keeps every one you leave out: the authentication mode and Entra ID or Okta settings, read-only, skill scripts, tools, scope, size and maximum replicas. The build method (`--local-build`) is kept as the tag `s1-secops-local-build` on the resource group. Settings are never written to your machine.

The console URL and token in Key Vault are kept unless you set `S1_CONSOLE_URL` or `S1_CONSOLE_API_TOKEN`. A secret is written only when its value differs from the stored one, so a run with nothing new creates no secret versions and does not restart the app. The API key stays the same unless you pass `--rotate-key`.

The audit settings are kept the same way. Whether audit records go to the AI SIEM, the ingest URL and the fail mode come from the deployed app, and the days of the write-once copy from the tag `s1-secops-audit-worm-days` on the resource group. The Log Write Key in Key Vault is replaced only when `MCP_AUDIT_HEC_TOKEN` holds a different value, and the ingest URL only when `MCP_AUDIT_HEC_URL` or `--audit-hec-url` gives another one. `S1_HEC_TOKEN` and `S1_HEC_INGEST_URL`, which the `hec_ingest` tool uses, fill in only a key or URL the deployment does not have yet, so a shell that sets them for other work never replaces a dedicated audit key. Turning the AI SIEM copy off keeps the URL and the key, so `--audit-siem` turns it back on without asking for them. A write-once copy that is on stays on unless you pass `--audit-worm-days 0`: when its tag is missing or out of date, `up` takes the days from the copy's retention policy, and stops and asks for `--audit-worm-days` when it finds no policy.

### What gets created

Every name starts with the prefix. The resource groups, vault and registry carry the tags `s1-secops-kit=azure` and `s1-secops-name=<prefix>`.

| Resource | Name | Created by |
|---|---|---|
| Resource group | `<prefix>-rg` | script |
| Key Vault (Azure RBAC, soft-delete retention 7 days) | `<prefix>-<hash>`, at most 24 characters | script |
| Container registry, Basic | `<prefix without hyphens><hash>` | script |
| Role assignment: you, Key Vault Secrets Officer on the vault | | script |
| Secrets `s1-console-url`, `s1-console-api-token`, `s1-mcp-api-key`, and `virustotal-api-key`, `shodan-api-key` when given | | script |
| Secret `s1-audit-hec-token`, the SDL Log Write Key, while the AI SIEM copy of the audit records is on | | script |
| Image `s1-secops-mcp-http:<version>` | | script (`az acr build` or `docker buildx`) |
| User-assigned managed identity | `<prefix>-id` | `main.bicep` |
| Role assignments: the identity, Key Vault Secrets User on each secret and AcrPull on the registry | | `main.bicep` |
| Log Analytics workspace, 30 days retention | `<prefix>-logs` | `main.bicep` |
| Container Apps environment | `<prefix>-env` | `main.bicep` |
| Container app, external HTTPS ingress, 1 to `maxReplicas` replicas | `<prefix>` | `main.bicep` |

With `--audit-worm-days`, also:

| Resource | Name | Created by |
|---|---|---|
| Resource group, with the extra tag `s1-secops-role=audit-archive` | `<prefix>-audit-rg` | script |
| Storage account, StorageV2, Standard LRS, HTTPS and TLS 1.2 only, no anonymous access, blob soft delete and versioning off | `<first 15 characters of the prefix without hyphens>aud<hash>` | `audit-archive.bicep`, a module of `main.bicep` |
| Blob container with a container-level retention policy of that many days, unlocked, append writes allowed | `insights-logs-containerappconsolelogs` | `audit-archive.bicep` |
| Diagnostic setting on the environment: console and system logs to the Log Analytics workspace | `<prefix>-logs` | `main.bicep` |
| Diagnostic setting on the environment: console logs to the storage account | `<prefix>-audit-archive` | `main.bicep` |

`<hash>` is six hex characters derived from the subscription id and the prefix, so the vault, registry and storage account names are the same on every run and unlikely to clash with names in other subscriptions.

The Key Vault Secrets Officer role stays with the account that ran `up`, so that account can read the console token until you remove it. `up` adds it again on the next run. To remove it in between:

```bash
az role assignment delete --assignee <your-object-id> --role "Key Vault Secrets Officer" --scope <key-vault-resource-id>
```

The Key Vault and the registry keep their default public network access. Requests to them still need an Entra ID identity with a role on them. The container app is the only resource that answers without an Azure sign-in, and its MCP endpoint rejects requests without a key or token.

How the script handles secrets:

- The API key is `openssl rand -hex 32`, made in memory and written only to Key Vault.
- Secret values are written with `az keyvault secret set --file` from a mode 600 file in a private temporary folder, which is removed when the script exits. They never appear in command lines, template parameters or deployment history, and the script prints none of them except the API key, which `key` prints when you ask.
- The app reads them as Key Vault references through its managed identity. Each reference names the secret version the script just wrote or found, so a new value takes effect when `up` restarts the app, not up to 30 minutes later. The deployment parameters hold only secret names and versions.
- The image is deployed by digest (`...@sha256:<digest>`), so a re-pushed tag cannot change what runs.

The container starts the image with `serve`, which runs the HTTP server. The server runs with `MCP_HOST=0.0.0.0` and `MCP_PORT=8080` (the image defaults), `MCP_PUBLIC_URL` set to the app's `https://` address, `MCP_TRUST_PROXY=true`, `S1_READ_ONLY=true` (with `--read-only false`, `S1_READ_ONLY=false`, and `MCP_ALLOW_ALL_CALLERS_WRITE=true` when nothing limits who may write) and `MCP_AUTH=bearer` (or `entra` or `okta`). The public URL's host is the only host name the server accepts, the same effect as setting `MCP_ALLOWED_HOSTS` to it.

For the audit trail it also gets `MCP_AUDIT_SIEM` (`on` or `off`), `MCP_AUDIT_FAIL_MODE`, `MCP_AUDIT_CLOUD=Azure`, `MCP_AUDIT_HEC_URL` once a URL is known and, while the AI SIEM copy is on, `MCP_AUDIT_HEC_TOKEN` as a Key Vault reference. The kit never sets `S1_HEC_INGEST_URL` or `S1_HEC_TOKEN`: those also turn on HEC ingest for the write tools, and a caller holding the same key could then write rows that look like audit records.

## Audit trail

The server writes one audit record for every MCP message and every refused MCP request, as a JSON line on its standard output. Refusals beyond a per-minute cap (`MCP_AUDIT_AUTH_FAIL_PER_MIN`, 60 by default) are counted in one record instead of recorded one by one. Callers appear as Entra object, tenant and app ids, as Okta user and app ids, or as a fingerprint of the API key, never as names or email addresses. Tool arguments appear as names, sizes and a keyed fingerprint, and request bodies and tool output are not recorded. Each record carries a sequence number and the SHA-256 of the record before it, so a missing, changed or reordered record shows up when the chain is checked. [audit-trail.md](../../../plugins/s1-secops-skills/docs/audit-trail.md) describes the record, the server settings and how to verify the chain.

| Copy | Default | Holds | Kept for |
|---|---|---|---|
| The app's logs in the Log Analytics workspace | always | everything the server prints | 30 days |
| AI SIEM, over HEC | on | the audit records, as `dataSource.name='SelfHosted SecOps MCP Audit Logs'` | the retention of the site that owns the Log Write Key: 14 days unless that site has a Data Retention Add-on |
| Write-once copy in Blob Storage | off | everything the server prints | the days you choose with `--audit-worm-days` |

### AI SIEM

- Use a Log Write Key that serves only the audit records, minted in a site that no other key writes to. A key writes only into the scope it was minted in, so rows sent with any other key cannot land where you read the audit records. When the vault has no audit key yet and only `S1_HEC_TOKEN` is set, the script stores that key and prints a note recommending a dedicated one; `MCP_AUDIT_HEC_TOKEN` replaces it later.
- The key is stored as the Key Vault secret `s1-audit-hec-token` and the app reads it at a pinned version, so a different key restarts the app with that key straight away.
- `--no-audit-siem` stops sending and removes the identity's read access to the key. The secret and the URL stay, for `--audit-siem` later.
- The Singularity Data Lake documents ingested events as read-only, with no customer API to change or delete them, and removes them when the site's retention ends. SentinelOne Support can hide ingested events from search on request, and users with the Manage permission for SDL parsers or log processing can change or drop records before they are stored. The sequence numbers and hashes make such gaps and changes visible. The documentation does not describe a write-once attestation for the Data Lake; when your auditors ask for one, add the write-once copy.
- Records in the AI SIEM, test records included, stay until the site's retention ends.

### Write-once copy

`--audit-worm-days <n>` keeps a copy of the app's console output in a storage account of its own resource group, `<prefix>-audit-rg`, under a container-level retention policy of `n` days.

- **How it gets there.** Container Apps sends logs to diagnostic settings only when the environment's log destination is Azure Monitor. While the copy is on, the environment uses that destination with two diagnostic settings: `<prefix>-logs` sends console and system logs to the workspace, and `<prefix>-audit-archive` sends console logs to the storage account. Azure Monitor writes with its own access, so the kit stores no storage key.
- **What changes in the workspace.** Queries use the tables `ContainerAppConsoleLogs` and `ContainerAppSystemLogs` with the columns `Log` and `ContainerAppName`, instead of `ContainerAppConsoleLogs_CL` with `Log_s` and `ContainerAppName_s`. The **Logs** menu on the app's portal pages is off; query the workspace instead.
- **What is copied.** Everything the container prints, operational lines included: a diagnostic setting cannot filter within a log category.
- **Delay and gaps.** Azure Monitor delivers to a diagnostic setting within 90 minutes, and Microsoft documents resource logs as not completely lossless. Compare the copy with the AI SIEM, using the sequence numbers, to find what either one missed.
- **Retention.** Azure Monitor appends to one blob per hour, and each blob is kept for `n` days from its last append. While the policy is unlocked it can be shortened, extended or deleted, so the copy can still be removed. Test with the unlocked policy, then lock it; Microsoft recommends locking soon after testing, typically within 24 hours.
- **Locking.** `up --audit-worm-lock` locks the policy, after you type the prefix (or with `--yes`). A locked policy can only be extended, at most five times, and neither the blobs, the container, the storage account nor `<prefix>-audit-rg` can be deleted until the retention of every blob has ended. Anything the server printed in that time, including any personal detail a log line may hold, stays that long. A deployment cannot change a locked policy, so `up` leaves it as it is and prints the `az storage container immutability-policy extend` command when `--audit-worm-days` differs.
- **Region.** Azure Monitor writes only to a storage account in the environment's region. When a kept copy is in another region than the one you deploy to, `up` stops before changing anything and names the copy's region; deploy there, or choose another `--name`.
- **Stopping it.** `up --audit-worm-days 0` deletes both diagnostic settings, then returns the environment to sending its logs straight to the workspace. The storage account and what it holds are kept; `down --delete-audit-worm` removes them while the policy is unlocked. If the deployment then fails, the environment has no diagnostic settings, so its console output is not stored until `up` succeeds; `up` says so when it stops.

### Checking the audit trail

`status` check 6 reads the last 300 console lines of one replica for the line the server prints when the AI SIEM first accepts a batch and whenever that changes:

- `audit sink: healthy`: PASS.
- `audit sink: unhealthy (<status>/<code>)`: FAIL. Check the ingest URL and the Log Write Key. Only the status and code are shown; the status is the HTTP status, or `network`, `timeout` or `gzip` when no answer came back.
- No such line in those lines: SKIP. A replica that has run for a while may have printed it earlier.
- AI SIEM copy off: SKIP.

An accepted batch shows that the key is valid, not that the records are in the scope you search. `status` therefore also prints this PowerQuery; run it in the AI SIEM in the scope of the Log Write Key:

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' | group n=count() by metadata.uid | group records=count()
```

## Cost

An estimate from the Azure retail price list for East US, in US dollars, on 24 December 2026. Prices change and differ by region and agreement, so check the [pricing calculator](https://azure.microsoft.com/pricing/calculator/) for your own figure.

| Item | Price | Per day at the default size |
|---|---|---|
| Container app, `small` (0.5 vCPU, 1 GiB), one replica always running | $0.000024 per vCPU-second and $0.000003 per GiB-second while active; $0.000003 for each while idle | $1.30 if busy all day, $0.39 if idle all day |
| Container registry, Basic | $0.1666 per day | $0.17 |
| Key Vault, Standard | $0.03 per 10,000 operations | under $0.01 |
| Log Analytics | $2.30 per GB ingested after the free monthly allowance | under $0.01 for a few MB of logs |
| Image builds with ACR Tasks | charged per second of build time, see [Container Registry pricing](https://azure.microsoft.com/pricing/details/container-registry/) | only when `up` builds an image, not daily |
| Audit records in the AI SIEM | ingest and retention as in your SentinelOne licence | not an Azure charge |
| Write-once copy: Azure Monitor export to storage | $0.25 per GB | about $0.01 together with the next row, at an assumed 10,000 requests a day |
| Write-once copy: Blob Storage, Hot LRS | $0.0208 per GB-month; write operations $0.05 per 10,000, other operations $0.004 per 10,000 | see the row above |

The write-once copy adds about $0.30 a month at an assumed 10,000 requests a day; the figure grows with the volume the server prints, and the blobs add storage for as long as their retention runs. The Log Write Key adds a few Key Vault operations, well under a cent.

About **$0.56 to $1.47 a day** at the default size, without the write-once copy and before the Container Apps free grant of 180,000 vCPU-seconds, 360,000 GiB-seconds and 2 million requests per subscription each month. `medium` doubles the container part. The replica is billed at the idle rate while it handles no requests, uses less than 0.01 vCPU and receives less than 1,000 bytes a second ([billing](https://learn.microsoft.com/azure/container-apps/billing)), which is most of the time between requests.

There is no environment management fee: Container Apps charges one only for a dedicated workload profile, private endpoints or planned maintenance, and `main.bicep` sets up none of them.

## Connect a client

The endpoint is `https://<app-fqdn>/mcp`; `up` prints it.

- **Copilot Studio:** follow [copilot-studio.md](../../../plugins/s1-secops-skills/docs/copilot-studio.md) from step 2 with this URL. With an API key, choose **API key**, **Header**, header name `x-api-key`, and paste the output of `deploy.sh key`. With Entra ID, use the OAuth 2.0 settings described there.
- **Gemini web app:** follow [gemini.md](../../../plugins/s1-secops-skills/docs/gemini.md) with this URL. Use `--auth okta`.
- **VS Code and Copilot CLI:** in `~/.copilot/mcp-config.json` on each user's machine, add this entry under `mcpServers`, and put the key in that user's `S1_SECOPS_MCP_KEY` environment variable:

  ```json
  "s1-secops": {
    "type": "http",
    "url": "https://<app-fqdn>/mcp",
    "headers": { "Authorization": "Bearer ${S1_SECOPS_MCP_KEY}" },
    "tools": ["*"],
    "timeout": 330000
  }
  ```

  For VS Code, see [A shared server](../../../plugins/s1-secops-skills/docs/copilot-vscode.md#a-shared-server).

The rate limit (120 messages a minute) counts per key and per replica. Everyone who shares the one key shares the limit.

## Limits of the Container Apps front door

- **Request timeout: 240 seconds.** Container Apps ends an HTTP request after 240 seconds ([Ingress in Azure Container Apps](https://learn.microsoft.com/azure/container-apps/ingress-overview#http)). That is below the 300 seconds the server allows (`MCP_REQUEST_TIMEOUT_MS`) and the reverse-proxy guide asks for, so a PowerQuery call that runs longer than 240 seconds fails at the front door even though the server would finish it. Narrow the time range or the query when that happens. [Premium ingress](https://learn.microsoft.com/azure/container-apps/premium-ingress) has a configurable idle request timeout of 4 to 30 minutes, but it needs an environment with a dedicated workload profile of at least two nodes, which `main.bicep` does not create and which costs far more than the default.
- **Request body size:** Microsoft does not document a limit for Container Apps ingress. The server accepts up to 1 MiB (`MCP_MAX_BODY_BYTES`). `status` sends a request body just under 1 MiB to confirm it gets through.
- **Host check:** the front door routes by host name, so a request with a different `Host` header may be refused by the front door with 404 before it reaches the server, which would answer 403. `status` accepts either.
- **Authorization header:** `status` check 3 confirms that it reaches the server.

## Troubleshooting

- **`TasksOperationsNotAllowed` from `az acr build`.** The subscription does not allow ACR Tasks. When Docker is installed, `up` builds the image on your machine instead and keeps that route for later runs; otherwise install Docker with `buildx` and run `up` again with `--local-build`.
- **`Could not connect to the registry login server` from `az acr login`, on a network that inspects TLS.** The Azure CLI checks certificates strictly, and some inspection proxies sign with a certificate authority that fails that check, so calls to `<registry>.azurecr.io` fail while other Azure calls work. `az acr check-health -n <registry> --yes` reports `CONNECTIVITY_SSL_ERROR`. Run `up` from a network without TLS inspection, or ask your network team to exempt `*.azurecr.io` from inspection.
- **`x509: certificate signed by unknown authority` when `--local-build` pushes.** A `docker-container` buildx builder does not use the certificates your machine trusts. Switch to Docker Desktop's own builder (`docker buildx use desktop-linux`, or `default` on Linux) and run `up` again.

## Teardown

```bash
mcp/deploy/azure/deploy.sh down
mcp/deploy/azure/deploy.sh leftovers
```

`down` first deletes the diagnostic settings on the environment, because Azure applies a deleted resource's diagnostic settings to a resource that is later created with the same name. It then force-deletes the Log Analytics workspace (otherwise it stays soft-deleted for 14 days) and deletes the resource group. Only then does it remove any role assignments left on the vault, its secrets and the registry, and purge the soft-deleted Key Vault, so the names are free for the next `up`. If deleting the workspace or the group fails, `down` stops there and reports it: the vault is not purged while the app may still be running. Run `down` again once the cause is fixed.

`down` purges the vault only when it carries the kit's tags. A vault with purge protection (from `--purge-protection`, or because a policy required it) cannot be purged: `down` reports it as soft-deleted until its purge date, Azure removes it then, and `leftovers` lists it until that date. A new `up` with the same `--name` before then recovers the vault with its secrets and carries on. A soft-deleted vault of that name without the kit's tags stops `up`; use another `--name` or wait for its purge date. `down` exits with an error when any other clean-up step fails.

`down` keeps the write-once audit copy and prints where it is. With `--delete-audit-worm` it deletes an unlocked retention policy, then `<prefix>-audit-rg` with the storage account. A locked copy is never deleted: `down` names it, `leftovers` lists it with the policy state and days, and `down` exits with an error, like any other step it skipped. Audit records in the AI SIEM are not affected by `down`; they stay until the site's retention ends.

## Update

Run `up` again after you update the repository. It builds the new image and deploys it by digest, with the settings and secrets of the existing deployment (see [Running up again](#running-up-again)).

For a manual deployment, check your parameters file against [Parameters](#parameters) first: it needs `auditHecUrl` and the `s1-audit-hec-token` secret, or `auditSiem` set to `false`.

## Manual deployment

These steps do what the script does, with commands you run yourself. They need a resource group, a Key Vault that uses Azure RBAC authorization and an Azure Container Registry (or any registry the app can pull from). Run the build from the root of the checkout; from a Sentinel-One/ai-siem checkout, use `-f mcp/docker/Dockerfile` and add the build arguments shown at the top of that file.

```bash
RG=<resource-group>
ACR=<registry-name>
KV=<key-vault-name>
```

**1. Build the image in your registry:**

```bash
VERSION=$(sed -n 's/^  "version": "\([^"]*\)",$/\1/p' mcp/s1-secops-mcp/package.json)
az acr build -r $ACR -t s1-secops-mcp-http:$VERSION -f mcp/docker/Dockerfile \
  --build-arg IMAGE_VERSION=$VERSION .
```

`az acr build` uploads the folder it is given. `deploy.sh` uploads a temporary copy that holds only the paths `mcp/docker/Dockerfile` copies; by hand, check what the folder holds before you upload it.

Instead of building, you can deploy the published image, `sentinelone/secops-mcps:<version>` on Docker Hub (see [Image](../../../plugins/s1-secops-skills/docs/remote-configuration.md#image)). `main.bicep` starts either image with `serve`. Copy it into your registry, read its digest there, and pass `<registry>.azurecr.io/<repository>@sha256:<digest>` as `image` with `acrName` set, so the app pulls it with its managed identity. `deploy.sh` always builds from the checkout and has no option for an existing image.

**2. Store the credentials in Key Vault.** Use a service user with a read-only role. `read -s` keeps the token out of your shell history, and piping it to `--file /dev/stdin` keeps it out of the process list, where `--value` would show it to other users of the machine:

```bash
az keyvault secret set --vault-name $KV -n s1-console-url --value "https://<name>.sentinelone.net"
read -rs T && printf '%s' "$T" | az keyvault secret set --vault-name $KV -n s1-console-api-token --file /dev/stdin --encoding utf-8 >/dev/null; unset T
```

For API key authentication instead of Entra ID, also store a key of at least 32 characters:

```bash
openssl rand -hex 32 | tr -d '\n' | az keyvault secret set --vault-name $KV -n s1-mcp-api-key --file /dev/stdin --encoding utf-8 >/dev/null
```

For the audit records in the AI SIEM, store the SDL Log Write Key the same way, and set `auditHecUrl` in the parameters. `auditSiem` is `true` unless you set it, so a parameters file without `auditHecUrl` fails: the deployment stops at the role assignment on a missing `s1-audit-hec-token` secret, or, when the secret exists, the server does not start without the URL. To keep the records out of the AI SIEM instead, set `auditSiem` to `false` (and leave `auditFailMode` at `open`):

```bash
read -rs T && printf '%s' "$T" | az keyvault secret set --vault-name $KV -n s1-audit-hec-token --file /dev/stdin --encoding utf-8 >/dev/null; unset T
```

For the write-once copy, register the `Microsoft.Insights` and `Microsoft.Storage` providers, create a resource group for it in the same region, and set `auditArchiveDays`, `auditArchiveResourceGroup` and `auditArchiveAccountName`. Lock the policy once you have tested it; after that, deploy with `auditArchiveManagePolicy` set to `false`:

```bash
az storage container immutability-policy show -g <audit-resource-group> --account-name <account> -c insights-logs-containerappconsolelogs --query etag -o tsv
az storage container immutability-policy lock -g <audit-resource-group> --account-name <account> -c insights-logs-containerappconsolelogs --if-match '<etag>'
```

**3. Deploy.** Copy `main.parameters.example.json` to `main.parameters.json` and fill it in, then run:

```bash
az deployment group create -g $RG -f mcp/deploy/azure/main.bicep -p @mcp/deploy/azure/main.parameters.json
```

The output `mcpUrl` is the address to give Copilot Studio.

**4. Check it:**

```bash
curl -s https://<app-fqdn>/healthz
curl -s https://<app-fqdn>/readyz
```

`/readyz` returns `{"ready":true}` once the console URL and token are loaded. Then run the checks in [self-hosting-reverse-proxy.md](../../../plugins/s1-secops-skills/docs/self-hosting-reverse-proxy.md#check-it) against the app's address.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `image` | (required) | Image reference. Use a digest (`...@sha256:<digest>`) so a re-pushed tag cannot change what runs |
| `acrName` | empty | Registry the app pulls from with its managed identity |
| `keyVaultName` | (required) | Vault holding the secrets |
| `consoleUrlSecretName`, `consoleTokenSecretName` | `s1-console-url`, `s1-console-api-token` | Secret names |
| `virusTotalSecretName`, `shodanSecretName` | empty | Optional threat-intelligence keys |
| `s1Scope` | empty | Default scope, `<accountId>` or `<accountId>:<siteId>` |
| `authMode` | `entra` | `entra`, `okta` or `bearer`. The script passes `bearer` unless you choose another with `--auth` |
| `entraTenantId` | the deployment's tenant | Directory id |
| `entraAudience` | (required for `entra`) | App id URI and/or client id of the server API app |
| `entraRequiredScopes` | `mcp.access` | Delegated scope the token must carry |
| `entraAllowedClientIds` | (required for `entra`, unless `entraRequiredRoles` is set) | Client ids of the apps allowed to call, for example the Copilot Studio client app |
| `entraRequiredRoles` | empty | App roles a caller must hold, instead of or with `entraAllowedClientIds` |
| `entraWriteRoles` | empty | App roles that may make changes when `readOnly` is `false` |
| `oktaIssuer`, `oktaAudience` | (required for `okta`) | Issuer of a custom authorization server, and its audience |
| `oktaRequiredScopes` | `mcp.access` | Scopes the token must carry |
| `oktaAllowedClientIds`, `oktaReadGroups` | (one is required for `okta`) | Client ids of the apps allowed to call, and groups that may call |
| `oktaWriteGroups` | empty | Groups that may also make changes. Required for `okta` when `readOnly` is `false` |
| `oktaGroupsClaim` | `groups` | The token claim that lists the caller's groups |
| `bearerSecretName` | `s1-mcp-api-key` | Secret holding the API key, for `bearer` |
| `secretVersions` | empty | Secret name to version id. A listed secret is read at exactly that version; any other at its latest version, which Container Apps picks up within 30 minutes |
| `readOnly` | `true` | Keep the server read-only. With `false` and an API key, or Entra ID without `entraWriteRoles`, the template also sets `MCP_ALLOW_ALL_CALLERS_WRITE=true`, so every accepted caller may write |
| `skillScripts` | `true` | Offer the skill script tools. They run offline in a sandbox; see [remote-security.md](../../../plugins/s1-secops-skills/docs/remote-security.md#skill-script-sandbox) |
| `containerSize` | `small` | `small` (0.5 vCPU, 1 GiB) or `medium` (1 vCPU, 2 GiB) |
| `toolAllowlist` | empty | Offer only these tools, comma separated |
| `maxReplicas` | 3 | The server is stateless, so it scales out freely |
| `auditSiem` | `true` | Send the audit records to the AI SIEM (`MCP_AUDIT_SIEM=on`). With `true`, `auditHecUrl` and the secret in `auditHecTokenSecretName` must be set: without the secret the deployment fails, and without the URL the server does not start |
| `auditHecUrl` | empty | AI SIEM ingest URL, `https://ingest.<region>.sentinelone.net` |
| `auditHecTokenSecretName` | `s1-audit-hec-token` | Secret holding the SDL Log Write Key, read while `auditSiem` is `true` |
| `auditFailMode` | `open` | `open`, `closed-write` or `closed-all`, see [Options](#options). `closed-write` and `closed-all` need `auditSiem` set to `true`; with `false` the server does not start |
| `auditArchiveDays` | `0` | Days of the write-once copy, 1 to 146000; `0` for no copy. Above 0, the environment sends its logs through Azure Monitor diagnostic settings |
| `auditArchiveResourceGroup` | empty | Existing resource group for the copy, in the environment's region. Required when `auditArchiveDays` is above 0 |
| `auditArchiveAccountName` | empty | Storage account for the copy, 3 to 24 lower case letters and digits. Required when `auditArchiveDays` is above 0 |
| `auditArchiveManagePolicy` | `true` | Create or update the unlocked retention policy. Set `false` once the policy is locked, because a deployment cannot change a locked policy |

## Rotating secrets

With the script, `up --rotate-key` replaces the API key and restarts the app; running `up` with new console credentials, or with a different Log Write Key in `MCP_AUDIT_HEC_TOKEN`, replaces those and restarts it too. Because the template points at the new secret versions, the restarted app reads the new values straight away, and the old API key stops working then.

By hand, update the Key Vault secret, then restart the revision so the app reads the new value. Without `secretVersions`, the app follows the latest version, and Container Apps can take up to 30 minutes to pick it up, so a restart straight after the update may still load the old value. Either pass the new version in `secretVersions` and deploy again before restarting, or wait for the automatic refresh:

```bash
az containerapp revision restart -g $RG -n s1-secops-mcp --revision <revision-name>
```

## License and support

The kit and the server are provided under the license in [LICENSE](../../../LICENSE) (AGPL-3.0), as is and without warranty. Review the code and the configuration against your own security and operational requirements before you run it in production. Running the server for people outside your organisation means offering them its source (AGPL-3.0 section 13).
