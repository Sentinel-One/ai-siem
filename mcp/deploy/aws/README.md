# Deploy to Amazon ECS on AWS Fargate

`deploy.sh` builds the server image, pushes it to Amazon ECR, stores the credentials in AWS Secrets Manager and deploys `template.yaml` with CloudFormation. The server then answers at `https://<your-host>/mcp` behind an Application Load Balancer, with TLS from AWS Certificate Manager.

```text
Copilot client --HTTPS--> Application Load Balancer (ACM certificate) --HTTP--> Fargate task :8080
```

The load balancer ends TLS. The task listens on plain HTTP inside the VPC, accepts connections only from the load balancer, and still checks every caller with its own API key, Entra ID token or Okta token.

The server keeps an audit trail of every MCP call. The kit sends it to SentinelOne AI SIEM by default and can also keep a write-once copy in S3; see [Audit trail](#audit-trail).

For what the remote edition is and how clients connect, see [docs/remote-server.md](../../../plugins/s1-secops-skills/docs/remote-server.md). Every server setting is in [docs/remote-configuration.md](../../../plugins/s1-secops-skills/docs/remote-configuration.md), and the security model in [docs/remote-security.md](../../../plugins/s1-secops-skills/docs/remote-security.md).

## What gets created

Everything carries the name prefix (default `s1-secops-mcp`) and the tag `s1-secops-mcp-kit=<name>`.

| Resource | Created by | Notes |
|---|---|---|
| ECR repository `<name>` | `deploy.sh` | Scan on push. Images are tagged with the version from `mcp/s1-secops-mcp/package.json` and deployed by digest. A lifecycle rule keeps the ten most recent untagged images |
| Secrets `<name>/s1-console-url`, `<name>/s1-console-api-token`, `<name>/mcp-bearer-tokens`, `<name>/audit-hec-token` | `deploy.sh` | The last holds the AI SIEM Log Write Key for the audit trail; it is not created with `--no-audit-siem`. Plus `<name>/virustotal-api-key` and `<name>/shodan-api-key` when you give those keys |
| CloudFormation stack `<name>` | `deploy.sh` | Everything below |
| VPC with two public subnets in two Availability Zones, an internet gateway and a route table | stack | Tasks get a public IP to reach ECR, Secrets Manager and the console, so there is no NAT gateway to pay for |
| Two security groups | stack | The load balancer accepts 443 and 80 from `--allowed-cidr`; the tasks accept 8080 from the load balancer only and send only HTTPS out |
| Application Load Balancer | stack | HTTPS listener with a TLS 1.2 and 1.3 policy that forwards only requests for your host name (any other `Host` gets a 403 from the load balancer), HTTP listener that redirects to HTTPS, idle timeout 330 s, invalid header fields dropped |
| ACM certificate | stack | Only with `--hosted-zone-id` and no `--certificate-arn`. Validated by DNS in that zone |
| Route 53 alias record for your host | stack | Only with `--hosted-zone-id` |
| ECS cluster, task definition and service | stack | One task, scaling out on CPU up to `--max-replicas` |
| CloudWatch log group `/ecs/<name>` | stack | 30 days by default (`--log-retention-days`) |
| IAM task execution role | stack | Can pull only from the kit's repository, write only to its log group, and read only the secrets above |
| S3 bucket for the write-once audit copy | stack | Only with `--audit-worm-days`. Object Lock with a default retention, versioning, SSE-S3 encryption, public access blocked (S3 blocks it on every new bucket; `--audit-worm-block-public-access` also makes the explicit call), TLS only, a lifecycle rule that empties it after the retention. Tagged also `s1-secops-mcp-kit-role=audit-archive`. Kept when the stack is deleted or the copy is turned off |
| Amazon Data Firehose stream `<name>-audit`, a subscription filter on `/ecs/<name>`, two IAM roles and the log stream `firehose-audit-errors` | stack | Only with `--audit-worm-days`. The filter passes only the audit lines to Firehose, which writes them to the bucket. The task cannot use either role |

The task starts the image with the `serve` command, which runs the HTTP server (without it the image runs the stdio server). The server gets its settings from the task definition: `MCP_HOST=0.0.0.0`, `MCP_PORT=8080`, `MCP_PUBLIC_URL=https://<your-host>`, `MCP_ALLOWED_HOSTS=<your-host>`, `MCP_TRUST_PROXY=true`, `S1_READ_ONLY=true` and `MCP_AUTH=bearer` unless you choose otherwise. With `--read-only false` and an access key, or Entra ID without `--entra-write-roles`, it also gets `MCP_ALLOW_ALL_CALLERS_WRITE=true`, so every accepted caller may write. For the audit trail it gets `MCP_AUDIT_SIEM` (`on` or `off`), `MCP_AUDIT_HEC_URL`, `MCP_AUDIT_HEC_TOKEN` (from the secret), `MCP_AUDIT_FAIL_MODE` and `MCP_AUDIT_CLOUD=AWS`. The kit never sets `S1_HEC_INGEST_URL` or `S1_HEC_TOKEN`: those turn on the ingest tools, which could then write rows that look like audit records. The secrets reach the server as environment variables through the task definition's `secrets` (`valueFrom` the secret ARN); their values never appear in the template, its parameters or the stack.

The container runs as the image's non-root user 65532 with every Linux capability dropped. The load balancer checks `/healthz`; the container's own health check calls `/readyz`, so a task that cannot load the console credentials is replaced and the deployment rolls back.

## Prerequisites

- AWS CLI v2, signed in. The script uses your `AWS_PROFILE` and `AWS_CONFIG_FILE` as they are. The region is `--region`, else `AWS_REGION`, else `AWS_DEFAULT_REGION`, else the profile's region, else `us-east-1`.
- Permissions to create the resources above: CloudFormation, EC2 (VPC), Elastic Load Balancing, ECS, IAM roles, ACM, Route 53 records, Secrets Manager, ECR (including lifecycle policies and tags), CloudWatch Logs and Application Auto Scaling. `down --delete-validation-record` also lists the account's regions and the certificates in each.
- For the write-once audit copy (`--audit-worm-days`), also: Amazon Data Firehose; S3 bucket configuration (Object Lock, versioning, encryption, lifecycle, bucket policy, ownership controls, tags, and the public access block with `--audit-worm-block-public-access`); `logs:PutSubscriptionFilter`; and `iam:PassRole` for the two roles the stack creates. `down`, `leftovers` and `status` use `tag:GetResources`, `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketTagging` and `s3:GetBucketObjectLockConfiguration` to find the copy, and `down --delete-audit-worm` needs `s3:ListBucketVersions`, `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention` and `s3:DeleteBucket`. `leftovers` also uses `ecs:DescribeClusters`.
- For the AI SIEM copy of the audit trail (on by default), an AI SIEM Log Write Key and your region's ingest host; see [Audit trail](#audit-trail).
- Docker with Buildx (Docker Desktop includes it), unless you deploy an existing image with `--image`. The image is built for `linux/amd64`; on an Apple silicon Mac that runs under emulation and takes longer.
- `openssl` and `curl`.
- A host name for the server, for example `mcp.example.com`, and one of:
  - a Route 53 public hosted zone for it in the same account (the stack then requests and validates the certificate and creates the DNS record), or
  - an issued ACM certificate for the host name in the deployment region, and DNS you manage yourself.
- A SentinelOne console API token for a service user with a read-only role, scoped to the accounts or sites the agent should see (see [docs/remote-security.md](../../../plugins/s1-secops-skills/docs/remote-security.md)).
- For Entra ID authentication, the two app registrations in [docs/copilot-studio.md](../../../plugins/s1-secops-skills/docs/copilot-studio.md#entra-id-app-registrations-oauth-20). For Okta, the setup in [docs/identity-providers.md](../../../plugins/s1-secops-skills/docs/identity-providers.md#okta).

An account can hold a public and a private hosted zone with the same name. The certificate validates only through the public one, so look its id up with the private zone filtered out:

```bash
aws route53 list-hosted-zones-by-name --dns-name example.com \
  --query "HostedZones[?Name=='example.com.' && Config.PrivateZone==\`false\`].Id" --output text
```

`up` reads the zone you give and stops, before it changes anything, when the zone is private or the host name is not in it.

## Deploy

Run from the root of the checkout. In a Sentinel-One/ai-siem checkout the kit is in `mcp/deploy/aws/`; the script finds the checkout's layout itself. Give the credentials in the environment, or leave them out and the script asks (the token without echo):

```bash
export S1_CONSOLE_URL=https://<console>.sentinelone.net
read -rs S1_CONSOLE_API_TOKEN && export S1_CONSOLE_API_TOKEN
export MCP_AUDIT_HEC_URL=https://ingest.<region>.sentinelone.net
read -rs MCP_AUDIT_HEC_TOKEN && export MCP_AUDIT_HEC_TOKEN

mcp/deploy/aws/deploy.sh up --domain mcp.example.com --hosted-zone-id <hosted-zone-id>
```

`MCP_AUDIT_HEC_URL` and `MCP_AUDIT_HEC_TOKEN` send the audit trail to AI SIEM. Without them, the script keeps the URL and key the stack already has. On the first `up`, or for a stack without them, it uses `S1_HEC_INGEST_URL` and `S1_HEC_TOKEN` if those are set, else asks. Those two never replace a stored audit URL or key, so a shell set up for the ingest tools cannot move the audit trail to their key. To deploy without the AI SIEM copy, pass `--no-audit-siem`.

With your own certificate and DNS:

```bash
mcp/deploy/aws/deploy.sh up --domain mcp.example.com --certificate-arn arn:aws:acm:<region>:<account-id>:certificate/<id>
```

At the end the script prints the MCP URL. Without `--hosted-zone-id`, it also prints the load balancer's DNS name: point your host name at it with a CNAME before clients connect.

`up` does this, in order:

1. Looks up the stack, the secrets and the ECR repository. If a lookup fails for any reason other than "not found", it stops before changing anything. If one of them exists without the tag `s1-secops-mcp-kit=<name>`, it stops too: the kit does not use or change what it did not create.
2. Stores the console URL and token in Secrets Manager. Secret values go to the CLI through a mode-600 temporary file that is removed when the script exits, never on a command line.
3. With API key authentication, generates a key with `openssl rand -hex 32` and stores it only in Secrets Manager. Later runs keep it; `--rotate-key` replaces it.
4. Stores the AI SIEM Log Write Key for the audit trail, unless `--no-audit-siem`. It reads the key from the environment once, removes it from the environment so no command it runs inherits it, and checks it before anything is changed. A later run reuses the stored key.
5. Creates the ECR repository, signs Docker in to it, builds `mcp/docker/Dockerfile` for `linux/amd64` and pushes it. The build context is a temporary copy that holds only the paths the Dockerfile `COPY` lines name (the server in `mcp/s1-secops-mcp/` with its HTTP front end, script sandbox and script allowlist, the dispatcher in `mcp/docker/`, the skills, `CLAUDE.md`, `LICENSE` and `THIRD_PARTY_NOTICES.md`), without tests, evals, build output, caches, `.git` or anything that looks like a certificate, key or local secret. The build arguments `MCP_DIR`, `SKILLS_DIR`, `PLUGIN_DIR` and `DOCKER_DIR` follow the checkout's layout, and `IMAGE_VERSION` is the server version.
6. Deploys the stack with the image digest, the secret ARNs and a fingerprint of the secrets' current versions, then waits until the service is stable. A new certificate waits for DNS validation first, which usually takes a few minutes.

Run `up` again to deploy a new build or change a setting. Every setting you leave out keeps the value the stack already has, so `up --rotate-key` keeps every other setting. Each `up` also builds and deploys the current checkout, unless the stack runs an image given with `--image`. To clear a list, the certificate ARN or the hosted zone, pass an empty value, for example `--tool-allowlist ''`; for `S1_SCOPE`, export it as an empty string. `up` prints each setting it changes. A change to who can reach the server, what it may do or what is recorded about it (`--scheme`, `--allowed-cidr`, `--auth` and the Entra ID settings, `--read-only`, `--skill-scripts`, `--tool-allowlist`, and the audit settings `--audit-siem`, `--audit-hec-url`, `--audit-fail-mode`, `--audit-worm-days`, `--audit-worm-lock`, `--audit-worm-block-public-access`) asks for confirmation first; `--yes` answers it, and without a terminal `up` stops unless you pass `--yes`. A stack deployed with an earlier version of the kit has no audit settings yet: the first `up` lists them as "not set before", turns the AI SIEM copy on, and needs the ingest URL and the Log Write Key (or `--no-audit-siem`).

A changed secret replaces the tasks so they read it, and an unchanged one does not: `up` compares a value from the environment with the stored one and writes a new version only when they differ, and the fingerprint of the current versions is part of the task definition. A secret you edit by hand is picked up the same way on the next `up`. To change only the console token, `export S1_CONSOLE_API_TOKEN` and run `up` again.

If a first deployment failed (`ROLLBACK_COMPLETE`), `up` asks to delete that empty stack and deploys again, keeping the secrets and the repository.

Optional settings:

| Option | Default | Meaning |
|---|---|---|
| `--name NAME` (or `S1_MCP_NAME`) | `s1-secops-mcp` | Prefix for every resource. Use different names for several deployments in one account |
| `--region REGION` | see Prerequisites | Deployment region |
| `--scheme` | `internet-facing` | `internal` puts the load balancer on private addresses in the new VPC only. Copilot Studio needs `internet-facing` |
| `--allowed-cidr` | `0.0.0.0/0` | IPv4 range allowed to reach the load balancer. Copilot Studio calls from Microsoft's cloud, so narrow this only for VS Code and Copilot CLI users |
| `--size` | `small` | `small` is 0.5 vCPU and 1 GiB; `medium` is 1 vCPU and 2 GiB |
| `--max-replicas N` | `3` | Scale out on CPU up to N tasks; `1` turns scaling off. The rate limit is per task |
| `--image URI@sha256:...` | build one | Deploy an existing `linux/amd64` image instead of building. It must be pinned by digest, and it must be public or in the kit's own repository `<name>`, because the task can pull privately only from there. Later runs keep this image; `--build` builds from the checkout again. See [Deploy the published image](#deploy-the-published-image) |
| `--auth` | `bearer` | `entra` with `--entra-tenant-id` (the directory id, a GUID), `--entra-audience`, and `--entra-client-ids` or `--entra-roles`. `--entra-scopes` defaults to `mcp.access`, or to none when `--entra-roles` is given without `--entra-client-ids`, so the app role is what admits a caller. `okta` with `--okta-issuer`, `--okta-audience`, and `--okta-client-ids` or `--okta-read-groups`; `--okta-scopes` defaults to `mcp.access` and `--okta-groups-claim` to `groups` |
| `--entra-write-roles`, `--okta-write-groups` | none | The app roles or Okta groups that may make changes with `--read-only false`. Other callers stay read-only ([read-only and read-write groups](../../../plugins/s1-secops-skills/docs/identity-providers.md)) |
| `--read-only` | `true` | `false` only with a console token whose role allows exactly the intended writes (see [Write access](../../../plugins/s1-secops-skills/docs/remote-security.md#write-access)). With `false`, every accepted caller may write when you use an access key, or Entra ID without `--entra-write-roles`: the kit sets `MCP_ALLOW_ALL_CALLERS_WRITE=true`. Okta needs `--okta-write-groups` |
| `--skill-scripts`, `--no-skill-scripts` | scripts on | Offer or remove the skill script tools |
| `--tool-allowlist LIST` | all tools | Offer only these tools, comma separated |
| `S1_SCOPE` | none | Default scope, `<accountId>` or `<accountId>:<siteId>` |
| `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY` | none | Each turns on its threat-intelligence tools |
| `--readonly-rootfs`, `--no-readonly-rootfs` | off | Read-only root filesystem with a task volume at `/tmp`; see below |
| `--log-retention-days N` | `30` | CloudWatch Logs retention: 1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180 or 365 |
| `--audit-siem`, `--no-audit-siem` | on | Send the audit trail to AI SIEM over HEC. Turning it off asks first. The task log keeps its copy either way |
| `--audit-hec-url URL` | `MCP_AUDIT_HEC_URL`, else the stack's, else `S1_HEC_INGEST_URL`, else asked | AI SIEM ingest host, `https://ingest.<region>.sentinelone.net`, with no path |
| `MCP_AUDIT_HEC_TOKEN` | else the stored key, else `S1_HEC_TOKEN`, else asked | The AI SIEM Log Write Key. Environment only, never a command-line option |
| `--audit-fail-mode MODE` | `open` | `open` keeps serving when AI SIEM cannot be reached and records the gap. `closed-write` refuses write calls whose audit record AI SIEM has not acknowledged; `closed-all` does that for every tool call. Both need the AI SIEM copy |
| `--audit-worm-days N` | off | Keep a write-once copy of the audit trail in S3 for N days (1 to 36500), in governance mode. `0` turns it off and keeps the copy |
| `--audit-worm-lock` | off | Put the write-once copy in compliance mode. You type the name to confirm (`--yes` confirms it); see [Governance or compliance](#governance-or-compliance) |
| `--audit-worm-buffer-seconds N` | `300` | How long Firehose gathers audit lines before it writes one object (60 to 900) |
| `--audit-worm-block-public-access`, `--no-audit-worm-block-public-access` | off | Set the four S3 Block Public Access settings on the write-once copy's bucket explicitly. S3 turns all four on for every new bucket, so the bucket blocks public access either way; the option is for organisations that require the explicit call. Leave it off where a service control policy denies `s3:PutBucketPublicAccessBlock`, which would roll the stack back. A stack whose copy predates this option keeps the explicit call |
| `--yes` | off | Answer the confirmation questions of `up` and `down` |
| `--dry-run` | off | Print every AWS and Docker command instead of running it, with secrets masked. It makes no AWS call |

To turn a threat-intelligence key off again, delete its secret (`aws secretsmanager delete-secret --secret-id <name>/virustotal-api-key --force-delete-without-recovery`) and run `up`.

### Deploy the published image

The image is published on Docker Hub as `sentinelone/secops-mcps:<version>`; the task starts it with `serve`. See [Image](../../../plugins/s1-secops-skills/docs/remote-configuration.md#image). `--image` takes any image pinned by digest, but the task can pull privately only from the kit's own ECR repository `<name>`, so copy the image there first:

1. Run `up` once without `--image`, or create the repository yourself and tag it `s1-secops-mcp-kit=<name>`: `up` refuses a repository without that tag.
2. Copy the `linux/amd64` image from Docker Hub into `<account-id>.dkr.ecr.<region>.amazonaws.com/<name>` with your registry tooling, and read the digest it gets there.
3. Run `up --image <account-id>.dkr.ecr.<region>.amazonaws.com/<name>@sha256:<digest>`.

A public image elsewhere also works, but then each new task pulls it from outside your account at start.

### Read-only root filesystem

The installers run the container with a read-only root filesystem and a small private `/tmp`. On Fargate the equivalent is a task volume at `/tmp`, but AWS documents that such a volume starts owned by `root` with mode `0755`, and the image does not declare `/tmp` as a volume, so the server's user 65532 could not write its skill script work folders there. With `--readonly-rootfs` the task therefore runs a short first container from the same image, as root with every capability dropped, that sets `/tmp` to mode `1777` and exits; the server starts after it succeeds. The option is off by default. Without it, the root filesystem is writable, which is how the image runs on Azure Container Apps.

## Check it

```bash
mcp/deploy/aws/deploy.sh status
```

`status` runs the four checks from [docs/self-hosting-reverse-proxy.md](../../../plugins/s1-secops-skills/docs/self-hosting-reverse-proxy.md#check-it) against the URL and prints PASS or FAIL for each:

1. `GET /readyz` returns `{"ready":true}`.
2. `POST /mcp` with no credential returns 401.
3. `POST /mcp` with the API key returns the tool list. With Entra ID or Okta, put an access token in `MCP_TEST_TOKEN` to run this check; otherwise it is skipped.
4. `POST /mcp` with `Host: other.example` returns 403. Here the load balancer answers it, since it forwards only your host name; the server's own Host check is the second line behind it.

It reads the key from Secrets Manager into a mode-600 header file that `curl` reads, so the key is never on a command line. Pass `--domain` to check a host name other than the stack's.

It then prints, for information, the latest `audit sink:` line each running task wrote to its own stream in `/ecs/<name>` in the last 7 days (whether AI SIEM accepts its records), the AI SIEM query that counts the records that arrived, and the write-once copy's bucket and mode. The server writes `healthy` once, when it first reaches AI SIEM or recovers, and `unhealthy` every minute while it cannot, so a task that has been healthy for more than 7 days shows no line. With the write-once copy, `status` also counts the entries in `firehose-audit-errors` from the last day and prints a WARN when there are any: Firehose retries a failed delivery for up to a day and then drops the records, and reports each failure only in that stream. Run the query in the site that owns the Log Write Key: a key minted for another site can be answered with success while its records are dropped, so the query, not the sink line, shows that records land.

## Connect the clients

Print the API key when you need to paste it into a client:

```bash
mcp/deploy/aws/deploy.sh key
```

- **Copilot Studio:** follow [docs/copilot-studio.md](../../../plugins/s1-secops-skills/docs/copilot-studio.md) with `https://mcp.example.com/mcp` as the server URL. For the API key, choose **API key**, **Header**, header name `x-api-key`, and paste the key. Copilot Studio calls from Microsoft's cloud, so it needs `--scheme internet-facing` and an `--allowed-cidr` that admits it.
- **Gemini web app:** follow [docs/gemini.md](../../../plugins/s1-secops-skills/docs/gemini.md) with the same server URL. Use `--auth okta`.
- **VS Code and Copilot CLI:** in `~/.copilot/mcp-config.json` on each user's machine, add a server of type `http` with the URL and the key in a header, taken from an environment variable:

  ```json
  {
    "mcpServers": {
      "s1-secops": {
        "type": "http",
        "url": "https://mcp.example.com/mcp",
        "headers": { "Authorization": "Bearer ${S1_SECOPS_MCP_KEY}" },
        "tools": ["*"],
        "timeout": 330000
      }
    }
  }
  ```

  Set `S1_SECOPS_MCP_KEY` in that user's environment. For VS Code, see [A shared server](../../../plugins/s1-secops-skills/docs/copilot-vscode.md#a-shared-server).

Everyone who uses one key shares its rate limit (120 messages a minute per task). For one key per client, store several keys, comma separated and each at least 32 characters, in the `<name>/mcp-bearer-tokens` secret, then run `up` again: it sees the new secret version and replaces the tasks so they read it.

## Load balancer limits

| Limit | Value | Effect |
|---|---|---|
| Idle timeout | 330 s here (AWS allows 1 to 4000 s) | Above the server's 300 s `MCP_REQUEST_TIMEOUT_MS`, so long PowerQuery calls finish. A deployment or scale-in waits up to 300 s for calls in flight |
| Request body | No load balancer limit for IP targets on the AWS quotas page | The server's own `MCP_MAX_BODY_BYTES` (1 MiB) applies |
| Request headers | 16 KB request line, 16 KB per header, 64 KB in all | Entra ID tokens fit well within this |
| TLS | `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` | TLS 1.2 and 1.3 only. Any `ELBSecurityPolicy-TLS13-1-2-*` policy can replace it through the `SslPolicy` template parameter |
| Host header | Only your host name is forwarded on port 443 | Any other name gets a 403 from the load balancer. The server's own Host check still sees the name clients used |

The server closes idle keep-alive connections after 65 seconds, while the load balancer keeps its side open for up to 330 seconds. AWS recommends a target idle timeout longer than the load balancer's, because a request sent on a connection the target is closing gets a 502. Expect an occasional 502 under light, bursty use; clients that retry recover.

## Audit trail

The server writes one audit record for every MCP message it handles, for every refused request on the MCP path (missing or wrong credential, rate limit, wrong Host or Origin), and when it starts and stops. Each record is an OCSF API Activity event and carries a sequence number and the SHA-256 hash of the record before it, so a changed record, or one missing from the middle of the chain, shows up when you verify it. Records lost from the very end of a chain leave no gap to see, although a missing `stop` record on a stopped instance is a sign of it. [docs/audit-trail.md](../../../plugins/s1-secops-skills/docs/audit-trail.md) describes the record, its fields, the verifier and [what the chain does not prove](../../../plugins/s1-secops-skills/docs/audit-trail.md#the-hash-chain).

The records hold no personal details by default: no names, e-mail addresses, UPNs, IP addresses, request bodies or tool output. A caller signed in with Entra ID appears as the Entra object id, tenant id and calling app id, which an administrator can look up in the Entra sign-in logs. A caller signed in with Okta appears as the Okta user id, domain and calling app id. A caller with an API key appears as a short fingerprint of the key. Tool arguments appear as their names, their size and an HMAC fingerprint keyed from the Log Write Key, so nobody without the key can guess them, while someone with the key can check whether a given call was made.

The records go to up to three places:

| Copy | When | Where |
|---|---|---|
| Task log | Always | CloudWatch Logs `/ecs/<name>`, kept for `--log-retention-days` |
| AI SIEM | By default; `--no-audit-siem` turns it off | Sent over HEC to the ingest host with the Log Write Key, as `dataSource.name='SelfHosted SecOps MCP Audit Logs'` |
| Write-once copy | With `--audit-worm-days N` | An S3 bucket with Object Lock, written by Firehose |

### Setting up AI SIEM

1. In the SentinelOne console, open **Policies and settings > AI SIEM > API Keys** and create a **Log Write** key. Create it in a site of its own that holds nothing else: a key writes only to the scope it was created in, so records from this server can then land only there, and another key, for example one given to the ingest tools as `S1_HEC_TOKEN`, cannot write rows into the same place.
2. Check that site's data retention. Without a Data Retention Add-on on the site, AI SIEM keeps third-party data for 14 days. The kit cannot set this.
3. Give the key to the kit in `MCP_AUDIT_HEC_TOKEN` and the ingest host for your region in `MCP_AUDIT_HEC_URL`, then run `up`. The kit stores the key in `<name>/audit-hec-token`.
4. Run `status`, then the query it prints, in that site.

AI SIEM stores ingested events read-only and offers no customer API to change or delete them; they are removed when the site's retention ends. SentinelOne Support can hide events from search on request (log masking), and users with the Parser or Log Processing Manage permission can change or drop records before they are stored. The hash chain shows such a change or gap when you verify a copy. Where a regulation asks for a write-once store under your own control, add the write-once copy.

The fail mode decides what happens when AI SIEM cannot be reached. With `open` (the default) the server keeps serving, keeps writing every record to the task log, and later writes a `sink_gap` record that names the missing range. `closed-write` refuses write calls until AI SIEM has acknowledged their audit record, and `closed-all` does the same for every tool call.

The fail mode also sets how the task hands its log to CloudWatch Logs, which holds the task-log copy and feeds the write-once copy. With `open` the log driver runs in non-blocking mode with a 25 MB buffer: the server never waits on CloudWatch Logs, and if throttling or an outage outlasts the buffer, the lines beyond it are dropped and show up as a gap when you verify that copy. With `closed-write` or `closed-all` it runs in blocking mode: no line is dropped, and while CloudWatch Logs cannot take the lines the server's writes wait, which slows or stalls it.

### Write-once copy

`--audit-worm-days N` adds a CloudWatch Logs subscription filter on `/ecs/<name>` with the pattern `{ $.mcp_audit = "v1" }`, which matches the audit lines only. CloudWatch Logs passes them to the Firehose stream `<name>-audit`, which unpacks them and writes them, gzipped, one object every `--audit-worm-buffer-seconds` (300 by default), under `audit/<yyyy>/<MM>/<dd>/` in the bucket. Every object version gets the bucket's default Object Lock retention of N days. The task can write only to CloudWatch Logs; the subscription and Firehose use roles of their own that the task cannot assume.

The bucket is kept when the stack is deleted and when you turn the copy off with `--audit-worm-days 0`, so it outlives the deployment. Turning the copy on again creates a fresh bucket; `down` and `leftovers` find every one by its tags. Once retention ends, a lifecycle rule removes the records, so a kept bucket stops costing anything.

#### Check the copy before you rely on it

S3 requires a checksum header on every upload to a bucket with a default Object Lock retention, and the Firehose documentation does not say whether Firehose sends one. Check it once in your account, a few minutes after the first calls:

```bash
B=$(aws cloudformation describe-stacks --stack-name <name> --region <region> \
  --query "Stacks[0].Outputs[?OutputKey=='AuditWormBucket'].OutputValue" --output text)
aws s3api list-object-versions --bucket "$B" --prefix audit/ --region <region> \
  --query 'Versions[].[Key,VersionId]' --output text
aws s3api get-object-retention --bucket "$B" --key <key> --region <region>
aws logs get-log-events --log-group-name /ecs/<name> --log-stream-name firehose-audit-errors \
  --region <region> --limit 20
```

Objects under `audit/` with a `GOVERNANCE` (or `COMPLIANCE`) retention, and no S3 errors in `firehose-audit-errors`, mean the copy works. If no object arrives and the error stream shows S3 refusing the upload, the copy does not work in your account: turn it off with `--audit-worm-days 0`. AWS documents that a CloudWatch Logs export task can write to a bucket with Object Lock retention, so a scheduled export of `/ecs/<name>` to an Object Lock bucket is the alternative. It copies the whole log group rather than the audit lines only, an export can take up to 12 hours to include the latest records, and the bucket needs a policy that lets CloudWatch Logs write to it ([Exporting log data to Amazon S3](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/S3Export.html)). The kit does not set that up.

#### Governance or compliance

The copy starts in governance mode: nobody can delete or overwrite a record before its retention ends, except a principal with `s3:BypassGovernanceRetention` that asks for the bypass explicitly. An administrator with `s3:*` has that permission, and `down --delete-audit-worm` uses it.

`--audit-worm-lock` switches the bucket's default to compliance mode. A record in compliance mode cannot be deleted or overwritten by anyone, including the account root user, until its retention ends, and the bucket cannot be deleted while it holds such records. The switch applies to records the bucket receives from then on; records already there keep governance mode until they expire. It cannot be undone, so `up` asks you to type the name first (`--yes` confirms it), and later runs keep the bucket in compliance mode. Turning the copy off with `--audit-worm-days 0` and on again starts a new bucket in governance mode; add `--audit-worm-lock` again to lock that one too. Choose the retention before you lock: every record from then on is kept, and billed, for that long. Try the copy in governance mode first, then lock it for production.

A locked copy also keeps whatever the records contain. They hold no personal details by default; a server run with `MCP_AUDIT_ARGS=full` (not something the kit sets) records tool arguments, and a locked copy keeps those until the retention ends.

## Cost

Estimated cost per day at the defaults (`small`, one task, `internet-facing`, API key, no threat-intelligence keys), from the AWS public price list API for US East (N. Virginia), price lists published 10 to 17 December 2026 and read on 24 December 2026. Your prices depend on region, usage and any agreements.

| Item | Rate | Per day |
|---|---|---|
| Fargate task, 0.5 vCPU and 1 GiB, Linux x86 | $0.04048 per vCPU-hour, $0.004445 per GB-hour | $0.59 |
| Application Load Balancer | $0.0225 per hour | $0.54 |
| Load balancer capacity units | $0.008 per LCU-hour; light use stays well under one LCU | up to $0.19 |
| Public IPv4 addresses: two for the load balancer, one for the task | $0.005 per address-hour | $0.36 |
| Secrets Manager: four secrets, or six with `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY` set (one fewer with `--no-audit-siem`) | $0.40 per secret-month | $0.05 ($0.08 with six) |
| ECR storage, CloudWatch Logs ($0.50 per GB ingested) | | a few cents |
| ACM public certificate, alias queries to the load balancer | free | $0 |
| **Total** | | **about $1.55 to $1.75** |

Each extra task when scaled out adds about $0.71 a day (task plus its public address). `medium` doubles the task cost to about $1.18 a day. With `--scheme internal` the load balancer has no public addresses, which saves $0.24 a day. Data transfer out to the internet is extra beyond the AWS free allowance. A new Route 53 hosted zone, if you create one for this, costs $0.50 a month.

The write-once audit copy adds the rows below, from the same price lists. The volume is an assumption, 2,000 audit records a day at about 700 bytes each; the costs scale with it and stay under a cent a day until tens of thousands of calls a day. AI SIEM ingest and retention are billed under your SentinelOne licence.

| Item | Rate | Per day |
|---|---|---|
| CloudWatch Logs subscription filter | no separate price found in the CloudWatch price list | $0 |
| Firehose ingestion | $0.029 per GB, billed in 5 KB steps per record | under $0.001 |
| Firehose decompression | $0.00325 per GB | under $0.001 |
| Firehose stream when idle | no hourly charge for a stream outside a VPC | $0 |
| S3 PUT requests | $0.005 per 1,000; at most 288 objects a day with the 300 s buffer (1,440 with 60 s) | $0.0014 ($0.0072 with 60 s) |
| S3 Standard storage, every kept version | $0.023 per GB-month | under $0.001 |
| **Total for the write-once copy** | | **about $0.002** (under $0.01 with a 60 s buffer) |

## Rotate secrets

- **API key:** `mcp/deploy/aws/deploy.sh up --rotate-key`, then `mcp/deploy/aws/deploy.sh key` and update every client. The other settings stay as they are. During the rolling deployment, old and new tasks both serve requests for a short time, so a client using either key can get a 401 until the old tasks stop. To rotate without that gap, add the new key next to the old one in the secret (comma separated), run `up`, move the clients over, then remove the old key and run `up` again.
- **Console token or URL:** export the new value and run `up` again.
- **AI SIEM Log Write Key:** create the new key in the same site, `export MCP_AUDIT_HEC_TOKEN`, run `up` again, then delete the old key in the console once `status` shows the sink healthy.

`up` replaces the tasks whenever a secret's current version changes, so they read the new value.

## Update

From a checkout of the new version, run `mcp/deploy/aws/deploy.sh up` with the same `--name` and `--region`. Settings you leave out keep their deployed values.

## Tear down

```bash
mcp/deploy/aws/deploy.sh down
```

`down` asks you to type the name, then deletes:

- the stack and everything in it (it drains connections for up to 300 seconds first);
- every secret named `<name>/...` that carries the kit's tag, with no recovery window;
- the ECR repository and its images;
- the log group, if anything is left of it;
- the stack's deregistered task definitions.

It keeps the write-once audit copies, the S3 buckets tagged `s1-secops-mcp-kit=<name>` and `s1-secops-mcp-kit-role=audit-archive`, and prints where they are. `down --delete-audit-worm` empties and deletes those in governance mode: it lists every object version and delete marker, deletes them with the governance bypass, 1,000 at a time, then deletes the bucket. Their records cannot be recovered. A bucket in compliance mode is never deleted: `down --delete-audit-worm` names it and ends with an error, and the lifecycle rule empties it once the retention ends. It finds the buckets by their tags and by the stack's `AuditWormBucket` output, and checks both tags on each bucket again before it touches it. If it cannot list the buckets or read one bucket's tags or Object Lock mode, it keeps them and ends with an error.

A first deployment that rolls back keeps its write-once bucket (Object Lock is on), and the tagging index may not list it, so `down` and `leftovers` also look for buckets named `<name>-auditwormbucket-*` in the region. `down --delete-audit-worm` deletes such a bucket only when it holds no object version and no delete marker; otherwise it names the bucket, leaves it, and ends with an error. AI SIEM records are not touched by `down`: they stay until the site's retention ends.

It deletes only what carries the tag `s1-secops-mcp-kit=<name>`. A stack of that name without the tag stops `down` before it deletes anything; a repository, log group or task definition without the tag is left in place and named in the output. If it cannot read the stack, it stops and deletes nothing. If the stack fails to delete, `down` shows the stack events and stops: the secrets, the repository and the log group stay, because the stack may still use them. Fix the cause and run `down` again.

The ACM DNS validation CNAME that the stack's certificate used stays in your hosted zone. It is harmless, and ACM uses the same record for every certificate for that name in the account, in any region, including a wildcard certificate for it. `down --delete-validation-record` removes it, but only after checking every enabled region of the account and finding no certificate that covers the name; if any of those lookups fails, the record stays.

Then it runs `leftovers`. Pass `--yes` to skip the question, for example in automation.

```bash
mcp/deploy/aws/deploy.sh leftovers --domain mcp.example.com --hosted-zone-id <hosted-zone-id>
```

`leftovers` lists anything still there with the name or the tag: the stack, tagged resources (from the Resource Groups Tagging API, which can lag a few minutes behind deletions; a deleted ECS cluster stays there as `INACTIVE` for a while, and `leftovers` reports it as index lag, not as a leftover), buckets named `<name>-auditwormbucket-*`, secrets including those scheduled for deletion, the repository, the log group, task definitions, the execution role and the two audit-copy roles, the write-once audit copies, the Firehose stream `<name>-audit` and any subscription filter on `/ecs/<name>`. With `--domain` it also lists certificates for the host name in the region, and with `--hosted-zone-id` the host's record and validation CNAMEs, so a kept validation record shows up here. A lookup that fails for any reason other than "not found" is reported, and the list is then marked incomplete.

`down` does not touch what the kit did not create: your hosted zone, a certificate you passed with `--certificate-arn`, a DNS record you made yourself, the service-linked roles AWS creates once per account for ECS and Application Auto Scaling, and the ECR sign-in Docker keeps in its credential store (an ECR token expires after 12 hours).

## Troubleshooting

- **The stack is stuck creating the certificate.** The certificate is validated through the hosted zone. Check that `--hosted-zone-id` is the public zone that serves the host name (see the lookup under [Prerequisites](#prerequisites)).
- **The stack rolls back on `AuditWormBucket` with an access denied error for `s3:PutBucketPublicAccessBlock`.** A service control policy denies the explicit Block Public Access call. Run `up` again without `--audit-worm-block-public-access`: the new bucket still blocks public access, because S3 turns that on for every new bucket.
- **The stack is in `ROLLBACK_COMPLETE`.** A first deployment failed and rolled back. The stack events in the CloudFormation console say why. Fix the cause and run `up` again: it offers to delete the empty stack and deploy again.
- **`up` says the stack is in `UPDATE_ROLLBACK_FAILED`.** An update failed and could not roll back. Fix what the stack events name, run `aws cloudformation continue-update-rollback --stack-name <name>`, wait for `UPDATE_ROLLBACK_COMPLETE`, then run `up` again.
- **`up` or `down` says a resource exists without the kit's tag.** Something named like the kit's resource already exists and the kit did not create it. Choose another `--name`, or tag the resource with `s1-secops-mcp-kit=<name>` if it really belongs to this deployment.
- **The service never becomes stable.** Read the log group `/ecs/<name>`. A `/readyz` failure means the console URL or token did not load.
- **`up` stops and asks for `MCP_AUDIT_HEC_URL` or the Log Write Key.** The AI SIEM copy of the audit trail is on by default. Export `MCP_AUDIT_HEC_URL` and `MCP_AUDIT_HEC_TOKEN`, or pass `--no-audit-siem`.
- **`Error response from daemon: Get "https://<account-id>.dkr.ecr.<region>.amazonaws.com/v2/": EOF`, on a network that inspects TLS.** The network drops the connection to the registry while other AWS calls work. Run `up` again from a network without TLS inspection, or ask your network team to exempt `*.dkr.ecr.<region>.amazonaws.com` from inspection. `up` carries on with what the first run created.
- **`status` shows `audit sink: unhealthy`.** AI SIEM refused the records. A 401 or 403 means the Log Write Key is wrong or revoked; replace it as in [Rotate secrets](#rotate-secrets). Meanwhile the records stay in the task log, and in fail mode `open` the server keeps serving.
- **The query finds no records while the sink is healthy.** The key was probably minted in another site, or you are querying another site: AI SIEM can accept records for a scope you are not looking at.
- **The write-once bucket stays empty.** See [Check the copy before you rely on it](#check-the-copy-before-you-rely-on-it).
- **Check 4 returns 200.** The load balancer forwards only your host name, and the server accepts any host only when `MCP_PUBLIC_URL` and `MCP_ALLOWED_HOSTS` are both empty; the template sets both. Look for a proxy in front of the load balancer that rewrites `Host`.

## License and support

The kit and the server are provided under the license in [LICENSE](../../../LICENSE) (AGPL-3.0), as is and without warranty. Review the code and the configuration against your own security and operational requirements before you run it in production. Running the server for people outside your organisation means offering them its source (AGPL-3.0 section 13).
