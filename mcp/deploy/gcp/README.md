# Deploy to Google Cloud Run

`deploy.sh` builds the image, stores the credentials in Secret Manager and runs the server on Cloud Run, with HTTPS on the service's `run.app` address. One script does the whole job, and the same script checks it, prints the access key and removes everything again.

```bash
mcp/deploy/gcp/deploy.sh up        --project <project-id>    # build, push and deploy
mcp/deploy/gcp/deploy.sh status    --project <project-id>    # run the four checks
mcp/deploy/gcp/deploy.sh key       --project <project-id>    # print the access key
mcp/deploy/gcp/deploy.sh down      --project <project-id>    # delete what 'up' created
mcp/deploy/gcp/deploy.sh leftovers --project <project-id>    # list anything still there
```

Add `--dry-run` to any of them to print the cloud commands instead of running them. A dry run calls nothing in Google Cloud and assumes an empty project, so read and write calls show placeholders such as `<digest>` and `<version>`.

For what the remote edition is and how clients connect, see [docs/remote-server.md](../../../plugins/s1-secops-skills/docs/remote-server.md). Every server setting is in [docs/remote-configuration.md](../../../plugins/s1-secops-skills/docs/remote-configuration.md), and the security model in [docs/remote-security.md](../../../plugins/s1-secops-skills/docs/remote-security.md).

## What gets created

Every resource name starts with the name prefix (`s1-secops-mcp` unless you pass `--name`), and every resource that takes labels gets `s1_kit=s1-secops-mcp-kit` and `s1_name=<name>`.

| Resource | Name | Purpose |
|---|---|---|
| Cloud Run service | `<name>` | The server, public over HTTPS on its `run.app` address |
| Service account | `<name>-run` | The service's identity. It can read only the secrets below |
| Secret Manager secrets | `<name>-s1-console-url`, `<name>-s1-console-api-token`, `<name>-mcp-bearer-tokens`, `<name>-audit-hec-token` (the AI SIEM Log Write Key for the audit trail), and when given `<name>-virustotal-api-key`, `<name>-shodan-api-key` | Credentials, passed to the server as environment variables |
| Artifact Registry repository | `<name>` (Docker) | The image |
| Cloud Storage bucket | `<name>-<project-id>-build` | Cloud Build's uploaded source and build logs. Soft delete is off, so deleting it leaves nothing behind |
| Service account | `<name>-build` | Runs the Cloud Build build. It can push images to the repository and read and write objects in the bucket, nothing else |
| Cloud Storage bucket (with `--audit-worm-days`) | `<name>-<project-id>-audit` | The write-once copy of the audit trail, with a retention policy. Soft delete is off |
| Cloud Logging sink (with `--audit-worm-days`) | `<name>-audit` | Copies the server's audit records, and nothing else, into the audit bucket |

All grants are on single resources: each secret, the repository and the buckets. The kit grants no project-level roles itself. Enabling the APIs adds Google's service agents to the project, with roles Google manages. With `--local-build` there is no build bucket and no build service account. With the write-once copy on, the sink's writer identity (the project's Cloud Logging service agent) gets Storage Object Creator on the audit bucket only, and the runtime service account gets no role on it.

Log sinks take no labels, so the sink carries the kit and the name in its description, like the service accounts.

`up` also enables these APIs: Cloud Run, Secret Manager, Artifact Registry, IAM and Cloud Logging, plus Cloud Build unless you use `--local-build`, and Cloud Storage when the write-once copy is on. Cloud Logging holds the service's logs and audit records in every deployment, and `up` reads the project's log sinks. `down` leaves the APIs enabled.

The script only changes or deletes resources it created. Service accounts carry the kit and the name in their description instead of labels. If a resource with one of these names exists without the kit's labels, `up` stops before changing anything, and `down` leaves it alone and lists it. If a lookup fails for any reason other than "not found" (an expired sign-in, a missing permission, an API turned off), the script stops rather than treat the resource as absent.

## Prerequisites

- The Google Cloud CLI (`gcloud`), signed in with `gcloud auth login`, and a project with billing turned on.
- On that project, the Owner role, or these roles: Cloud Run Admin, Secret Manager Admin, Artifact Registry Administrator, Storage Admin, Cloud Build Editor, Service Account Admin, Service Account User, Service Usage Admin, Browser (to read the project number) and Logs Viewer (`roles/logging.viewer`). Every command reads the project's log sinks or the server's logs: `up`, `down` and `leftovers` look for the audit log sink (`logging.sinks.get`, `logging.sinks.list`), and `status` reads the server's logs. For the write-once audit copy, also Logs Configuration Writer (`roles/logging.configWriter`) or Logging Admin, to create, change and delete the log sink.
- bash, curl and openssl. For `--local-build`, also Docker with buildx.
- A SentinelOne console API token for a service user with a read-only role, scoped to the accounts or sites the agent should see (see [remote-security.md](../../../plugins/s1-secops-skills/docs/remote-security.md)).
- For the audit trail, an AI SIEM Log Write Key and the ingest URL of your region (see [Audit trail](#audit-trail)), or `--no-audit-siem`.
- For Entra ID authentication, the two app registrations in [copilot-studio.md](../../../plugins/s1-secops-skills/docs/copilot-studio.md#entra-id-app-registrations-oauth-20). For Okta, the setup in [identity-providers.md](../../../plugins/s1-secops-skills/docs/identity-providers.md#okta).

The script never sets a default project or region in your gcloud configuration; it passes `--project` and `--region` on every call.

## Deploy

From the root of the checkout (in a Sentinel-One/ai-siem checkout the kit is in `mcp/deploy/gcp/`; the script finds the checkout's layout itself):

```bash
export S1_CONSOLE_URL=https://<name>.sentinelone.net
read -rs S1_CONSOLE_API_TOKEN && export S1_CONSOLE_API_TOKEN
export MCP_AUDIT_HEC_URL=https://ingest.<region>.sentinelone.net
read -rs MCP_AUDIT_HEC_TOKEN && export MCP_AUDIT_HEC_TOKEN
mcp/deploy/gcp/deploy.sh up --project <project-id>
```

Without those variables, `up` asks for the console URL and token, and the AI SIEM ingest URL and Log Write Key (the token and the key without echo). When no audit key or ingest URL is deployed yet, `up` also takes them from `S1_HEC_TOKEN` and `S1_HEC_INGEST_URL`, and says so; a key of its own is still the better choice (see [Sending to AI SIEM](#sending-to-ai-siem)). Optional variables: `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY` turn on the threat-intelligence tools, and `S1_SCOPE` sets the default scope.

`up` then:

1. enables the APIs, and creates the repository, the bucket and the two service accounts;
2. stores each credential in Secret Manager from stdin, and makes a new access key with `openssl rand -hex 32`; with `--audit-worm-days`, it also creates the audit bucket and the log sink;
3. builds the image for linux/amd64 with Cloud Build from `mcp/docker/Dockerfile`, tagged with the version in `mcp/s1-secops-mcp/package.json`, with the build arguments for the checkout's layout (`MCP_DIR`, `SKILLS_DIR`, `PLUGIN_DIR`, `DOCKER_DIR`) and `IMAGE_VERSION`. The kit always builds from the checkout: it has no option to deploy an existing image such as the published `sentinelone/secops-mcps:<version>` (see [Image](../../../plugins/s1-secops-skills/docs/remote-configuration.md#image));
4. deploys the service by image digest with `--args=serve`, which starts the HTTP server, with each secret pinned to its current version;
5. reads the addresses Cloud Run lists for the service, sets `MCP_PUBLIC_URL` and `MCP_ALLOWED_HOSTS` to them if needed, disables any secret version the service no longer uses, locks the audit copy's retention policy when you pass `--audit-worm-lock`, and runs the four checks.

At the end it prints the MCP URL: the first address Cloud Run lists for the service, normally `https://<name>-<project-number>.<region>.run.app/mcp`. Get the access key with `deploy.sh key`.

Running `up` again is safe: it reuses what exists, keeps the access key (a switch from `--auth entra` back to `--auth bearer` makes a new one), adds a secret version only when a value you pass has changed, and deploys a new revision. Every setting you leave out keeps the value the running service has, so `up` with no options redeploys with the same authentication, tool list, scope, size and the rest. To change a setting, pass its option; to clear the tool list or the scope, pass an empty value (`--tools ''`, `--scope ''`). `up` prints the settings it will use and which ones it kept. A running service without audit settings gets the defaults, so `up` then needs the AI SIEM ingest URL and Log Write Key, or `--no-audit-siem`. `S1_HEC_TOKEN` and `S1_HEC_INGEST_URL` never replace a stored audit key or a deployed ingest URL: `up` ignores them then, and says so. To change the key or the URL, use `MCP_AUDIT_HEC_TOKEN` and `MCP_AUDIT_HEC_URL` or `--audit-hec-url`.

### Region

Everything goes in `us-central1` unless you choose another region with `--region <region>` or the `S1_MCP_REGION` variable. Use the same region for `status`, `key` and `down`. Pick a region that has Cloud Run, Artifact Registry and Cloud Build; the build runs in the same region. If Cloud Build is not offered there, use `--local-build`.

### Options

The defaults apply to a new service. On an existing service, an option you leave out keeps its current value.

| Option | Default | Meaning |
|---|---|---|
| `--project` | (required) | Project id |
| `--region` | `us-central1` (`S1_MCP_REGION`) | Region for every resource |
| `--name` | `s1-secops-mcp` (`S1_MCP_NAME`) | Name prefix, 2 to 24 characters |
| `--auth` | `bearer` | `bearer` (an access key), `entra` or `okta` |
| `--entra-tenant-id` | (required for `entra`) | Directory id |
| `--entra-audience` | (required for `entra`) | App id URI and/or client id of the server API app, comma separated |
| `--entra-scopes` | `mcp.access`, or none when only `--entra-roles` is given | Delegated scopes the token must carry |
| `--entra-client-ids` | (required for `entra`, unless `--entra-roles` is set) | Client ids of the apps allowed to call, for example the Copilot Studio client app |
| `--entra-roles` | empty | App roles a caller must hold, instead of or with `--entra-client-ids`. Without client ids, every caller must hold the role |
| `--entra-write-roles` | empty | App roles that may make changes with `--read-write`. Other callers stay read-only ([read-only and read-write groups](../../../plugins/s1-secops-skills/docs/identity-providers.md)) |
| `--okta-issuer`, `--okta-audience` | (required for `okta`) | Issuer of a custom authorization server, `https://<okta domain>/oauth2/<id>`, and its audience ([setup](../../../plugins/s1-secops-skills/docs/identity-providers.md#okta)) |
| `--okta-scopes` | `mcp.access` | Scopes the token must carry |
| `--okta-client-ids`, `--okta-read-groups` | (one is required for `okta`) | Client ids of the apps allowed to call, and groups that may call |
| `--okta-write-groups` | empty | Groups that may also make changes. Required with `--read-write` |
| `--okta-groups-claim` | `groups` | The token claim that lists the caller's groups |
| `--read-write`, `--read-only` | read-only | Turn read-only mode off, or back on. Turn it off only with a console token whose role allows exactly the intended writes; see [Write access](../../../plugins/s1-secops-skills/docs/remote-security.md#write-access). With `--read-write`, every accepted caller may write when you use an access key, or Entra ID without `--entra-write-roles`: the kit sets `MCP_ALLOW_ALL_CALLERS_WRITE=true`. Okta needs `--okta-write-groups` |
| `--no-skill-scripts`, `--skill-scripts` | scripts on | Leave out, or offer, the skill script tools |
| `--tools` | all allowed tools | Offer only these tools, comma separated. `--tools ''` offers all of them again |
| `--scope` | `S1_SCOPE` | Default scope, `<accountId>` or `<accountId>:<siteId>`. `--scope ''` clears it |
| `--size` | `small` | `small` (1 vCPU, 1 GiB) or `medium` (1 vCPU, 2 GiB) |
| `--max-instances` | 3 | 1 to 10. The server is stateless, so it scales out freely |
| `--warm`, `--no-warm` | off | Keep one instance running, or stop doing so (see below) |
| `--local-build`, `--cloud-build` | Cloud Build | Build with `docker buildx` on your machine and push, or with Cloud Build. `--local-build` runs `gcloud auth configure-docker <region>-docker.pkg.dev`, which adds a credential helper to your Docker configuration |
| `--rotate-key` | off | Replace the access key. Clients need the new key |
| `--no-invoker-iam-check`, `--invoker-iam-check` | invoker check on | Make the service public by turning off the invoker check instead of granting the invoker role to `allUsers` (see below), or go back to the `allUsers` grant |
| `--audit-siem`, `--no-audit-siem` | on | Send the audit records to AI SIEM over HEC, or stop doing so. Turning it off asks for confirmation |
| `--audit-hec-url` | `MCP_AUDIT_HEC_URL`, else the deployed value, else `S1_HEC_INGEST_URL` | AI SIEM ingest URL, `https://ingest.<region>.sentinelone.net` |
| `--audit-fail-mode` | `open` | `open`, `closed-write` or `closed-all`: whether the server refuses calls when their audit record cannot be delivered (see [Audit trail](#audit-trail)). The closed modes need AI SIEM sending: `up` stops when one is set together with `--no-audit-siem` |
| `--audit-worm-days` | off | Keep a write-once copy of the audit records in Cloud Storage for this many days, 1 to 36500. `0` turns the copy off and keeps the bucket. Turning it off asks for confirmation |
| `--audit-worm-lock` | off | Lock the copy's retention policy. This cannot be undone; it asks for confirmation |
| `--dry-run` | off | Print the commands instead of running them |
| `--yes` | off | Do not ask for confirmation: in `down`, and in `up` when it turns off an audit setting or locks the copy |
| `--delete-audit-worm` | off | `down` only: also delete the write-once audit copy, unless it is locked |

The AI SIEM Log Write Key is never a command-line option: it comes from `MCP_AUDIT_HEC_TOKEN`, or a prompt on the first `up` (or `S1_HEC_TOKEN` when no audit key is stored yet). `up` refuses a key shorter than 16 characters or with spaces in it, as the server does.

`up` stores the size, warm, instance, build and invoker settings as labels on the service (`s1_size`, `s1_warm` and so on, next to `s1_auth`), and the audit settings as `s1_audit_siem`, `s1_audit_worm` and `s1_audit_fail`. The authentication, tool list, scope, read-only and audit settings also come from the service's own environment variables.

`small` is 1 vCPU rather than Azure's 0.5 vCPU because Cloud Run allows only one request at a time per instance below 1 vCPU, and an MCP client sends requests in parallel.

## Server settings

The service runs with `MCP_HOST=0.0.0.0`, `MCP_PORT=8080`, `MCP_PUBLIC_URL` and `MCP_ALLOWED_HOSTS` set to the service's address, `MCP_TRUST_PROXY=true`, `S1_READ_ONLY=true` (with `--read-write`, `S1_READ_ONLY=false`, and `MCP_ALLOW_ALL_CALLERS_WRITE=true` when nothing limits who may write) and `MCP_AUTH=bearer` (or `entra` or `okta`). It starts the image with `serve`. For the audit trail it sets `MCP_AUDIT_SIEM=on` (or `off`), `MCP_AUDIT_HEC_URL`, `MCP_AUDIT_FAIL_MODE`, `MCP_AUDIT_CLOUD=GCP` and `MCP_AUDIT_DELIVERY=sync`. `S1_CONSOLE_URL`, `S1_CONSOLE_API_TOKEN`, `MCP_BEARER_TOKENS`, `MCP_AUDIT_HEC_TOKEN`, `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY` come from Secret Manager through `--set-secrets`, each pinned to a version. The kit never sets `S1_HEC_INGEST_URL` or `S1_HEC_TOKEN`. Every setting is in [remote-configuration.md](../../../plugins/s1-secops-skills/docs/remote-configuration.md).

Health checks: a startup probe and a liveness probe on `/healthz`. The startup probe holds traffic until the server answers.

## Audit trail

The server writes one audit record for every MCP message it handles, for refused sign-ins and for rate-limit refusals, plus a record when an instance starts and stops. Refused sign-ins above a per-minute cap (`MCP_AUDIT_AUTH_FAIL_PER_MIN`, 60 by default) are counted in one record a minute rather than recorded one by one. Each record is an OCSF API Activity event on one line of the container's standard output, in the form `{"mcp_audit":"v1","record":{...}}`. Each record carries a sequence number and the SHA-256 of the record before it from the same instance, so a changed, missing or reordered record shows up when the chain is checked. [audit-trail.md](../../../plugins/s1-secops-skills/docs/audit-trail.md) lists the fields and shows how to check the chain.

The records hold no names, user principal names or e-mail addresses. A caller appears as a pseudonymous id: the Entra object id or Okta user id, with the tenant id or Okta domain and the calling-app id (or, with an access key, a fingerprint of the key). An object id identifies a person only together with your directory, but privacy laws such as the GDPR still count it as personal data. Tool arguments are recorded as their names, their size and a keyed HMAC-SHA256 fingerprint, not their values; write calls also record the ids of the objects they change, such as the API path, an alert id or site ids. Client IP addresses are not recorded unless you turn that on.

The records go to up to three places:

| Copy | When | Kept for |
|---|---|---|
| Cloud Logging | Always, from standard output | The retention period of the project's `_Default` log bucket |
| AI SIEM | By default (`--no-audit-siem` turns it off) | The retention of the AI SIEM site that owns the Log Write Key |
| Cloud Storage bucket `<name>-<project-id>-audit` | With `--audit-worm-days N` | N days, write-once |

### Sending to AI SIEM

1. Create a Log Write Key in the console under **Policies and settings > AI SIEM > API Keys** (no API creates one). A key writes only to the scope it was created in, so create it in a site set aside for audit records, and use that site for no other ingest key.
2. Give that site a Data Retention Add-on that matches your audit policy. Without one, AI SIEM keeps third-party data for 14 days. The kit cannot set this.
3. Pass the key in `MCP_AUDIT_HEC_TOKEN` and the ingest URL of your region (`https://ingest.<region>.sentinelone.net`) in `MCP_AUDIT_HEC_URL` or `--audit-hec-url`, or answer the prompts.

`up` stores the key in Secret Manager as `<name>-audit-hec-token` from stdin, pins the service to that version and lets only the runtime service account read it. The server receives it as `MCP_AUDIT_HEC_TOKEN`. With `--no-audit-siem`, `up` removes the runtime service account's access to the secret after the deploy and keeps the secret, so `--audit-siem` can turn sending back on without the key. Do not reuse it as `S1_HEC_TOKEN`: the server's ingest tools write with that variable, so on a `--read-write` deployment a caller could use it to write events, including into the audit site. The kit never sets `S1_HEC_TOKEN`.

The server sends the records in gzip batches to the HTTP Event Collector, with `dataSource.name` set to `SelfHosted SecOps MCP Audit Logs`. Cloud Run gives an instance CPU only while it handles a request, so the kit sets `MCP_AUDIT_DELIVERY=sync`: each reply waits, for 1.5 seconds at most by default, until AI SIEM acknowledges the audit records of that request.

`--audit-fail-mode` decides what happens when AI SIEM cannot be reached:

- `open` (default): calls go ahead. The server keeps the records queued and retries; they are in Cloud Logging in any case. If the queue fills up, a `sink_gap` record sent once AI SIEM answers again names the sequence numbers it missed.
- `closed-write`: a write tool call is refused, and nothing is changed, unless its audit record is acknowledged first. Read calls go ahead.
- `closed-all`: every tool call and resource read is refused that way.

To check delivery, run `status`. Check 5 reads the server's latest `audit sink:` line from Cloud Logging, and `status` prints a PowerQuery to run in the site that owns the key:

```text
dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' | group n=count() by metadata.uid | group records=count()
```

The query is the proof that the records landed: AI SIEM can accept an upload made with a key from another scope without storing it in the site you look at.

Records in AI SIEM are stored read-only, and there is no customer API to change or delete them; they are removed when the site's retention period ends. SentinelOne Support can hide accidentally ingested data from search on request, and users with the Manage permission for SDL parsers or log processing can change or drop records before they are stored. The sequence numbers and hashes make such a change or a gap visible. When your audit policy needs a write-once store, add the Cloud Storage copy below.

### Write-once copy in Cloud Storage

`--audit-worm-days N` creates the bucket `<name>-<project-id>-audit` (Standard storage, uniform bucket-level access, public access prevention, soft delete off) with a retention policy of N days, and the Cloud Logging sink `<name>-audit` with this filter:

```text
resource.type="cloud_run_revision" AND resource.labels.service_name="<name>" AND jsonPayload.mcp_audit="v1"
```

Only the audit records are copied; the rest of the service's logs are not. Cloud Logging writes them to the bucket in hourly batches, as JSON files of log entries, and the first files can take two to three hours to appear. No object in the bucket can be deleted or replaced until it is older than the retention period. The sink's writer identity can only create objects, and the runtime service account has no access to the bucket. Cloud Logging stores each record as a structured payload, so the copy is not byte for byte the line the server wrote; the chain check in [audit-trail.md](../../../plugins/s1-secops-skills/docs/audit-trail.md) reads it as it is.

The copy depends on the sink, which anyone with Logs Configuration Writer on the project can change. Every `up` reads the sink: one that was turned off, or given exclusions, is put back as the kit made it, and one left behind while the copy is off (for example by an `up` that stopped part-way) is deleted after a confirmation. Between runs, nothing watches it. The filter matches on the service name and the record's form, so an entry that a principal with Logs Writer on the project writes through the Cloud Logging API in the same form is copied too. Such an entry cannot join the server's own chains without a hash mismatch, but it can form a chain of its own: check that each instance id in the copy also appears in AI SIEM.

The retention policy starts unlocked, so a project owner can still shorten or remove it, which is what `down --delete-audit-worm` does. For production, lock it after a test period:

```bash
mcp/deploy/gcp/deploy.sh up --project <project-id> --audit-worm-days 365 --audit-worm-lock
gcloud storage buckets describe gs://<name>-<project-id>-audit --format="default(retention_policy)" --project=<project-id>
```

Locking cannot be undone. Afterwards the period can only be raised, no object can be deleted before it is older than the period, the bucket cannot be deleted until every object is, and Cloud Storage puts a lien on the project that blocks deleting the project. Whatever a record holds stays for the full period. `up` asks you to type the name before it locks; with `--yes`, the option itself is the confirmation. The lock runs last, after the deploy succeeds.

Running `up` with another `--audit-worm-days` value changes the retention period; a locked period can only be raised, and `up` stops before changing anything when you ask for less. `--audit-worm-days 0` deletes the sink and keeps the bucket and its records; it asks for confirmation.

## Why the service is public, and how callers are checked

Cloud Run can check callers itself with IAM, but then each request must carry a Google-signed identity token for the service, which expires after an hour. Copilot Studio sends an API key or an OAuth token from its own sign-in (Entra ID or Okta), and VS Code and the Copilot CLI send a fixed header; none of them can get or refresh a Google identity token. So the kit lets every request through to the container (`--allow-unauthenticated`), and the server checks each caller itself with the access key, or an Entra ID or Okta token. Calls without valid credentials get 401 from the server.

If your organization's policy does not allow `allUsers` in IAM policies (domain restricted sharing), the grant is refused and the service stays private, so every request gets 403 from Google's front end. `up` reads the service's IAM policy after deploying and warns when `allUsers` is missing, and check 2 in `status` then reports the 403. Run `up` again with `--no-invoker-iam-check`, which turns off the Cloud Run invoker check on the service instead.

## Cold starts and `--warm`

By default the service scales to zero instances when idle, and costs nothing for compute while idle. The first request after an idle spell starts an instance, which takes a few seconds. Copilot clients wait for it, but the first tool list after a quiet period is slower.

`--warm` keeps one instance running (`--min-instances 1`). There is no cold start, and the idle instance is billed at Cloud Run's lower idle rate (see the cost table).

## Check it

```bash
mcp/deploy/gcp/deploy.sh status --project <project-id>
```

`status` runs the four checks from [self-hosting-reverse-proxy.md](../../../plugins/s1-secops-skills/docs/self-hosting-reverse-proxy.md#check-it) and an audit check, and prints PASS or FAIL for each:

1. `/readyz` returns `{"ready":true}`.
2. A call with no credentials gets 401. A 403 here means Google's front end refused the call before it reached the server (see the section above).
3. Calls with the access key list the tools, 10 in a row. For a few minutes after a deploy, some of Google's front ends may not have the `allUsers` grant yet and answer with their own 401 page; the check waits for them, up to 5 minutes, and says how many calls they refused. The refusals can also come in a short burst after the check has passed, so a client that gets a 401 page from Google in the first minutes after a new service is created should retry. A refusal from the server itself fails at once. With Entra ID or Okta this needs a user token, so `status` skips it; test from the client.
4. A call with another `Host` header is refused. On Cloud Run this is normally a 404 or another 4xx from Google's front end, which has no route for an unknown host, so the request never reaches the server and the server's own Host check is not tested here. The check sends HTTP/1.1 so the `Host` header goes out as written. Any 4xx other than 401 passes; 401 or 200 fails.
5. The audit sender's latest `audit sink:` line from the last 7 days in Cloud Logging says `healthy`. `unhealthy` or `internal error` fails, and so does a failed log read. With no line yet (the server writes one after its first delivery), with `--no-audit-siem`, or on a service deployed without the audit settings, the check is skipped and says why. `status` then prints the PowerQuery that confirms the records landed in AI SIEM (see [Sending to AI SIEM](#sending-to-ai-siem)).

`status` reads the key version the service uses from Secret Manager into memory and hands it to curl in a temporary file only you can read, removed when the script exits.

## Connect the clients

Get the key when you need it:

```bash
mcp/deploy/gcp/deploy.sh key --project <project-id>
```

- **Copilot Studio:** follow [copilot-studio.md](../../../plugins/s1-secops-skills/docs/copilot-studio.md) with the MCP URL as the server URL. For the access key, choose **API key**, **Header**, header name `x-api-key`, and paste the key.
- **Gemini web app:** follow [gemini.md](../../../plugins/s1-secops-skills/docs/gemini.md) with the MCP URL as the server URL. Use `--auth okta`.
- **VS Code and Copilot CLI:** in `~/.copilot/mcp-config.json` on each user's machine, add a server of type `http` with the MCP URL and the header `Authorization: Bearer ${S1_SECOPS_MCP_KEY}`, with the key in that user's `S1_SECOPS_MCP_KEY` environment variable. For VS Code, see [A shared server](../../../plugins/s1-secops-skills/docs/copilot-vscode.md#a-shared-server).

Everyone who uses the key shares the server's rate limit (`MCP_RATE_LIMIT_PER_MIN`, 120 a minute per instance).

## Cloud Run limits that apply

| Limit | Value | Effect here |
|---|---|---|
| Request timeout | Set to 360 seconds; Cloud Run allows up to 60 minutes | Above the server's own 300 second limit (`MCP_REQUEST_TIMEOUT_MS`), so long PowerQuery calls finish and a timeout comes from the server with a clear error |
| Request body | 32 MiB over HTTP/1 | Above the server's 1 MiB limit (`MCP_MAX_BODY_BYTES`) |
| Response | 32 MiB unless streamed | The server never streams: every reply is one JSON body, so each reply must stay under 32 MiB |
| Concurrency | Set to 20 requests per instance | Cloud Run adds instances beyond that, up to `--max-instances` |
| Host header | Passed through unchanged | The server's Host allowlist sees the `run.app` name |
| `X-Forwarded-Proto` | Set by Google's front end | Not used: the kit always sets `MCP_PUBLIC_URL`, and the server builds its own URLs from that |

A service can also have Cloud Run's older address form, `https://<name>-<hash>-<region-code>.a.run.app`. `up` allows every address Cloud Run lists for the service, plus the `<name>-<project-number>.<region>.run.app` address, and uses the first listed one as `MCP_PUBLIC_URL`.

## Cost per day

Estimate at list prices for us-central1 (Tier 1), checked on 2026-12-24 from the Cloud Run, Secret Manager, Artifact Registry, Cloud Build, Cloud Logging and Cloud Storage pricing pages. Your bill depends on use, free tiers and any discounts.

| Item | Default (scale to zero, `small`) | `--warm` (`small`) |
|---|---|---|
| Cloud Run while idle | $0.00 | about $0.43 (1 vCPU and 1 GiB at the idle rate of $0.0000025 per vCPU-second and per GiB-second); about $0.65 with `medium` |
| Cloud Run while serving | about $0.10 per hour an instance spends handling requests ($0.000024 per vCPU-second, $0.0000025 per GiB-second), after the monthly free tier of 180,000 vCPU-seconds and 360,000 GiB-seconds | the same |
| Secret Manager | about $0.01 (four active secret versions with the audit key, or six with `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY` set, at $0.06 a month each; the free tier covers six versions per billing account) | the same |
| Artifact Registry | under $0.01 for a few images ($0.10 per GiB a month after 0.5 GiB free) | the same |
| Cloud Build | about 5 to 10 build-minutes per `up` that changes the code: free within 2,500 minutes a month, then $0.006 a minute | the same |
| Build bucket | a few MB of sources and logs: under $0.01 | none with `--local-build` |
| Audit records in Cloud Logging | $0.00 within the first 50 GiB a month per project, then $0.50 per GiB. At an assumed 1 KB per record and 10,000 requests a day, about 0.3 GB a month | the same |
| Write-once audit copy (`--audit-worm-days`) | $0.00 at the volume above: routing logs to Cloud Storage is free with no Class A operation charge, and Standard storage is about $0.02 per GiB a month after 5 GB-months free | the same |
| AI SIEM ingest | under your SentinelOne licence | the same |

So an idle default deployment costs about $0.01 to $0.02 a day, plus about $0.10 for each hour of request handling. With `--warm`, add about $0.43 a day. Requests cost $0.40 per million after 2 million free a month, and data sent to clients, and the audit records sent to AI SIEM, are billed at Cloud Run's network rates. With sync delivery, the wait for AI SIEM's acknowledgement counts as request handling time.

## Rotating secrets

- **Console token or URL:** run `up` again with the new `S1_CONSOLE_API_TOKEN` or `S1_CONSOLE_URL`. It adds a secret version and deploys a revision that uses it.
- **Access key:** `up --rotate-key`, then give clients the new key from `deploy.sh key`.
- **Threat-intelligence keys:** run `up` with the new `VIRUSTOTAL_API_KEY` or `SHODAN_API_KEY`.
- **AI SIEM Log Write Key:** run `up` with the new key in `MCP_AUDIT_HEC_TOKEN`. To move to another ingest region, also pass `--audit-hec-url`.

You need no other options: settings you leave out keep their current values. After a successful deploy, `up` disables every other version of each secret the service uses, so an old token or key can no longer be read. Disabled versions are kept and Secret Manager can still charge for them; to remove them for good, use `gcloud secrets versions destroy`. `key` always prints the key version the running service uses.

## Update

From a checkout of the new version, run `mcp/deploy/gcp/deploy.sh up --project <project-id>` with the same `--name` and `--region`. Settings you leave out keep their deployed values.

## Tear down

```bash
mcp/deploy/gcp/deploy.sh down --project <project-id>
mcp/deploy/gcp/deploy.sh leftovers --project <project-id>
```

`down` asks you to type the name, then deletes the Cloud Run service, the audit log sink, every secret with the kit's labels, the Artifact Registry repository with its images, the build bucket with the uploaded sources and build logs, and both service accounts. Pass the same `--region` and `--name` you used for `up`. Secret Manager and Artifact Registry delete at once, and the buckets were created with soft delete off, so nothing waits in a recovery state and keeps costing money.

`down` keeps the write-once audit bucket and the records in it, and says where it is. To delete it as well, add `--delete-audit-worm`: `down` then removes the bucket's retention policy and deletes the bucket with its objects. A bucket whose retention policy is locked cannot be deleted until every object in it is older than the retention period, and Cloud Storage keeps a lien on the project until then. `down` leaves such a bucket, lists it with the reason, and exits with status 1.

Before it deletes anything, `down` looks up the audit log sink and the audit bucket, so a lookup that fails (a missing Logs Viewer role, for example) stops it while everything is still in place. It then deletes the service first. If that fails, it stops there and leaves the secrets and everything else in place, so a running service never loses its credentials. A resource with one of the kit's names but without its labels (or, for the log sink and the service accounts, the kit's mark in the description) is left alone, listed at the end, and `down` exits with status 1.

`leftovers` lists anything that still carries the prefix or the labels: Cloud Run services, secrets, the audit log sink, repositories in every location, buckets and service accounts. Cloud Run services are listed in every region, unless your gcloud configuration sets `run/region`; then only that region is listed, and `leftovers` says so. It exits with status 1 when something is left, which includes an audit bucket that `down` kept; it then reminds you that `down` deletes that bucket only with `--delete-audit-worm`. `down` and `leftovers` read the project's log sinks and never turn the Cloud Logging API on. With the API off they say the log sinks were not checked, and exit with status 1. A few things stay by design:

- The APIs stay enabled. Disable them yourself if nothing else in the project uses them, after `leftovers` reports nothing left: with the APIs off, `leftovers` cannot list and stops with an error.
- A deleted service account can be restored for 30 days, then it is removed for good. `gcloud iam service-accounts list` does not show it, and during those days describing it returns `PERMISSION_DENIED` rather than "not found". `up` reads that combination as absent and creates the account again, so you can run `up` with the same name straight after `down`.
- Cloud Build keeps each build in its build history, which cannot be deleted.
- Log entries from Cloud Run and Cloud Build stay in Cloud Logging until its retention period ends.
- The log sink writes as the project's shared Cloud Logging service agent. Deleting the sink does not remove the agent, and the agent has no role left once the audit bucket is gone.
- Audit records already sent to AI SIEM cannot be deleted; they stay until the retention period of the site that owns the key ends.

## Security notes

- Secret values reach `gcloud` only on stdin (`--data-file=-`). They are never in command arguments, so other users cannot see them in the process list, and never in the script's output, apart from `key`.
- The script removes the credential variables from its environment once it has read them, so the `gcloud`, `docker` and `curl` processes it starts do not inherit them. Every `gcloud` call that reaches Google Cloud runs with `--no-log-http`, so a configuration with HTTP logging turned on does not write secret values to the gcloud logs.
- The generated Cloud Build and environment files hold no secrets. They live in a temporary folder only you can read, removed when the script exits.
- The upload to Cloud Build holds only what the image build needs. `up` copies the paths `mcp/docker/Dockerfile` copies (read from its `COPY` lines: the server with its HTTP front end, script sandbox and script allowlist, the dispatcher in `mcp/docker/`, the skills, `CLAUDE.md`, `LICENSE` and `THIRD_PARTY_NOTICES.md`) into a temporary folder, leaving out tests, evals, build output, caches, `.git`, certificates, keys and files that look like local secrets, and uploads that folder with [gcloudignore](gcloudignore) as its ignore file, which repeats those exclusions. Nothing else in your checkout is uploaded. The same copy is the build context with `--local-build`.
- The runtime service account can read only this deployment's secrets. The build service account can push only to its repository and use only objects in its bucket (`roles/storage.objectAdmin` and `roles/storage.legacyBucketReader` on that bucket); it cannot change the bucket's settings or IAM policy.
- The AI SIEM Log Write Key reaches the server only as `MCP_AUDIT_HEC_TOKEN`, never as `S1_HEC_TOKEN`, so the server's ingest tools cannot write with it. With AI SIEM sending off, the runtime service account cannot read the key. `up` asks for confirmation before it turns off sending to AI SIEM, stops the write-once copy, deletes a leftover audit sink or locks the copy.
- The kit's service accounts have no role on the write-once audit bucket, and the log sink's writer identity can only create objects in it, so none of them can change or delete the copy.

## License and support

The kit and the server are provided under the license in [LICENSE](../../../LICENSE) (AGPL-3.0), as is and without warranty. Review the code and the configuration against your own security and operational requirements before you run it in production. Running the server for people outside your organisation means offering them its source (AGPL-3.0 section 13).
