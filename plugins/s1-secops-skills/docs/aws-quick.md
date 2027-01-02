# AWS Quick

The complete guide to running the SentinelOne SecOps skills in AWS Quick (Amazon Quick). You get the same ten skills, the same `s1-secops-mcp` server and the same SOC analyst persona as every other client, packaged for Quick: one ZIP per skill, a local connector entry the launcher writes for you, and the persona as a reference document.

Four parts: install the launcher and store credentials, add the connector, add the skills and the persona, then check the install.

- [Prerequisites](#prerequisites)
- [What the Quick build contains](#what-the-quick-build-contains)
- [Step 1: Install the launcher and store credentials](#step-1-install-the-launcher-and-store-credentials)
- [Step 2: Add the s1-secops-mcp connector](#step-2-add-the-s1-secops-mcp-connector)
- [Step 3: Add the skills](#step-3-add-the-skills)
- [Step 4: Add the SOC analyst persona](#step-4-add-the-soc-analyst-persona)
- [Step 5: Check the install](#step-5-check-the-install)
- [Write access](#write-access)
- [Sharing with your organisation](#sharing-with-your-organisation)
- [Troubleshooting](#troubleshooting)
- [Upgrading](#upgrading)
- [Uninstall](#uninstall)
- [The remote option](#the-remote-option)
- [Quick limits that apply](#quick-limits-that-apply)

---

## Prerequisites

| Requirement | Check | Notes |
|---|---|---|
| AWS Quick desktop app | It opens and you can sign in | Local connectors are created in the desktop app. The web and mobile apps use the [remote option](#the-remote-option) |
| Docker (Desktop on macOS and Windows, Engine on Linux), running | `docker info --format '{{.ServerVersion}}'` | The server runs in the `sentinelone/secops-mcps` image; nothing else is installed on the host |
| An OS keychain | macOS and Windows: built in. Linux: `secret-tool --version` and an unlocked Secret Service | Credentials live here, never in a connector entry |
| SentinelOne API token | Settings → Users → Service Users | [Community guide](https://community.sentinelone.com/s/article/000005291). Viewer or higher for read; a role with write for response actions |
| Regional endpoint URLs | `S1_CONSOLE_URL`, `S1_HEC_INGEST_URL` | [SentinelOne endpoint URLs by region](https://community.sentinelone.com/s/article/000004961) |
| VirusTotal and Shodan API keys | Optional | They turn on the built-in `ti_vt_*` and `ti_shodan_*` tools. Details in [installation.md → Prerequisites](./installation.md#prerequisites) |

---

## What the Quick build contains

`build.sh` writes the Quick build to the plugin's `dist/quick/` folder ([ai-siem `plugins/s1-secops-skills/dist/quick/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/dist/quick)):

| File | What it is | Where it goes in Quick |
|---|---|---|
| `<skill>.zip` (ten) | One skill per ZIP, `SKILL.md` at the root, worded for Quick | **Skills**, **Create**, **From file** |
| `soc-analyst-operating-guide.md` | The Principal SOC Analyst persona | An agent's **Reference documents** |
| `mcp.json` | A local connector entry that runs the launcher through `$HOME` (macOS and Linux) | **Connectors**, **Local connector**, **Import** |
| `README.md` | Short install steps | |

Each ZIP stays under Quick's 6 MB per-skill limit; the build fails if one does not. The persona is a reference document rather than agent instructions because it is longer than the 50,000-character instruction limit.

---

## Step 1: Install the launcher and store credentials

One command, in a terminal on your machine. macOS or Linux:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install --quick
```

Windows (PowerShell):

```powershell
$f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install -Quick
```

`install --quick` (Windows: `-Quick`), safe to re-run:

1. Copies the launcher to `~/.local/bin/s1-secops-mcp-launch.sh` (Windows: `%USERPROFILE%\bin\s1-secops-mcp-launch.ps1`).
2. Writes a connector entry with the launcher's real path to `~/s1-secops-mcp/aws-quick/mcp.json` (Windows: `$HOME\s1-secops-mcp\aws-quick\mcp.json`) and prints that path. The file belongs to this install; an `s1-secops-mcp` entry in it that does not run the launcher is never replaced.
3. Pulls the image, or warns that Docker is not running.
4. If no console token is stored, runs `setup`, which prompts for each value without echo and stores it in the OS keychain. The minimum is `S1_CONSOLE_URL` and `S1_CONSOLE_API_TOKEN`; press Enter to skip the optional keys.
5. Prints whether the server is read-only (the default) and which built-in tools are on.

Options go on the same command: `--read-write` for [write access](#write-access), `--output-dir <folder>` so `outputFile` results land in a folder you can open, `--profile <name>` for a second tenant. Every value and the security model: [credentials.md](./credentials.md).

> **IOC writes** need a console token minted at a single account or site (a token that spans accounts gets HTTP 403, code 4030010). Store it under its own profile with `setup --profile <name>` and add a second local connector under another name, with `--profile <name>` before `s1-secops-mcp` in its **Arguments**.

---

## Step 2: Add the s1-secops-mcp connector

1. In the AWS Quick desktop app, open **Customize** and choose the **Connectors** tab.
2. Choose **Create**, then **Local connector**, and choose the **Import** type.
3. Enter the path `install --quick` printed and confirm the `s1-secops-mcp` server Quick detects in it.

If the first start times out while Docker pulls or starts the image, edit the connector and raise **Timeout (seconds)** to 120 (Quick accepts 5 to 300; the default is 30).

To fill the **Local** type by hand instead, run `~/.local/bin/s1-secops-mcp-launch.sh config` and copy its values:

| Field | Value |
|---|---|
| Name | `s1-secops-mcp` |
| Command | `<home>/.local/bin/s1-secops-mcp-launch.sh`, with your home folder written out (no `~`) |
| Arguments | `--image sentinelone/secops-mcps:<tag> s1-secops-mcp` |
| Environment variables | none for read-only. Settings only (`S1_READ_ONLY`, `S1_OUTPUT_DIR`, `S1_PROFILE`), never tokens |

Launcher options (`--image`, `--profile`) go before the server name; anything after `s1-secops-mcp` is passed to the server inside the container. The `mcp.json` in `dist/quick/` is the same entry, written to find the launcher through `$HOME`, for macOS and Linux; on Windows use the file `install -Quick` writes.

The connector runs on your machine, so its tools are available while the machine is on and Docker is running. Docker Desktop only needs to be running: Quick starts the container itself through the launcher.

---

## Step 3: Add the skills

1. In AWS Quick, open **Customize** and choose the **Skills** tab.
2. Choose **Create**, then **From file**, and upload one ZIP from `dist/quick/`. Repeat for each of the ten skills: `mgmt-console-api`, `powerquery`, `sdl-api`, `sdl-dashboard`, `sdl-log-parser`, `sdl-solutions`, `hyperautomation`, `soc-investigator`, `threat-hunter` and `detection-lab`.
3. Choose **Try it** on a skill to test it in a conversation, then **Publish** it.

Each skill's `SKILL.md` frontmatter holds its name and description, which Quick uses to decide when the skill applies. You can also name a skill in your message to load it.

The ZIP route is the one this repo builds and tests. Quick assembles plugins in the app, from skills, agents and connectors you already have; there is no plugin file to import (see [Sharing with your organisation](#sharing-with-your-organisation)).

---

## Step 4: Add the SOC analyst persona

The persona is what makes every conversation work like a Principal SOC Analyst: it enumerates the Data Lake's sources, triages open alerts, enriches every indicator and holds verdicts to evidence.

1. Open **Customize**, choose the **Agents** tab, choose **Create**, then **From chat**, and describe a SentinelOne SOC analyst agent.
2. On the **Capabilities** tab, add `soc-analyst-operating-guide.md` from `dist/quick/` under **Reference documents**, and add the `s1-secops-mcp` connector under **Connectors** if it is listed (an agent can use your other connectors either way). Leave **Skills** empty so the agent can use every skill, or add the ten.
3. On the **Instructions** tab, keep the instructions short and point at the guide, for example: "Act as the Principal SOC Analyst in the attached SOC analyst operating guide. Follow it for every request, and use the s1-secops-mcp connector and the SentinelOne skills for all tenant work."
4. Test the agent in chat, then choose **Publish**. To start every new chat with it, make it your default agent.

Quick reads a reference document as written, which suits an operating guide that must not drift. The guide fits Quick's reference document limits (up to 100,000 characters of extracted text).

---

## Step 5: Check the install

In a new conversation with the agent, ask:

```text
smoke test s1 secops skills
```

The agent checks the `s1-secops-mcp` connector and which built-in threat-intel tools are on, confirms the skills are available, and reports any missing credential or unreachable endpoint. The phrase is an ordinary request, not a skill name: any wording that asks for those checks works.

From a terminal, without Quick, the [cleared-environment test](./credentials.md#verifying-the-keychain-actually-serves-the-credentials) proves the keychain serves each value to the launcher.

---

## Write access

The server is read-only by default: tools that change the tenant (alert status, verdicts and notes, dashboards, parsers, lookups, workflows, ingest) are refused. To allow them, either:

- add the environment variable `S1_READ_ONLY` = `false` to the `s1-secops-mcp` local connector, or
- run `install --quick --read-write` (Windows: `-Quick -ReadWrite`), remove the old `s1-secops-mcp` connector and import the file it writes.

Writes then run with your API token's console permissions and are recorded in the server's audit log. Read [read-only.md](./read-only.md) before you turn it on.

---

## Sharing with your organisation

Every user runs the launcher and imports the local connector on their own machine, because a local connector runs where it is installed. Skills and the persona agent can be shared once and kept in sync:

- **Skills.** The owner publishes each skill and chooses **Share**, with specific people or groups or with the whole account (**Share with all**). People add it from **Browse all**, under **Shared with me**, and stay on the owner's published version.
- **Plugins.** An owner can bundle the skills and the persona agent into a Quick plugin on the **Plugins** page, publish it and share it, so each person installs the set in one step.

Administrators decide whether skills and plugins can be shared, and can require approval before a skill is shared. AWS references: [skills](https://docs.aws.amazon.com/quick/latest/userguide/working-with-skills.html), [plugins](https://docs.aws.amazon.com/quick/latest/userguide/working-with-plugins.html).

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| The `s1-secops-mcp` connector shows an error in **Customize → Connectors** | Check that Docker is running (`docker info \| head -3`), then edit the connector and save it, or restart the Quick desktop app. |
| The connector times out on its first start | Edit it and raise **Timeout (seconds)** to 120. The image pull on first use takes 30 to 90 seconds. |
| macOS: the connector never starts, and running the command by hand shows `Operation not permitted` | The command points at a launcher under `~/Documents`, `~/Desktop` or `~/Downloads`, where macOS privacy protection can stop an app from running scripts. Run `install --quick` again: it keeps the launcher in `~/.local/bin/`. Then import the new file. |
| The command path contains `~` or `<home>` | JSON does not expand them. Import the file `install --quick` writes, which has the real path. |
| A `purple-mcp`, `virustotal` or `shodan` connector fails | It is left over from an older setup. Delete it in **Customize → Connectors**: `s1-secops-mcp` has the built-in replacements. To keep one of those servers, install it from its official source: [connect-optional-tools.md](./connect-optional-tools.md). |
| `ti_vt_*` or `ti_shodan_*` tools are not available | That key is not in the keychain. Run the launcher's `setup`, then restart the Quick desktop app so the server starts again with the key. |
| A tool returns `s1-secops-mcp is in read-only mode (S1_READ_ONLY)` | Expected by default. See [Write access](#write-access). |
| A tool returns `scope_required` | The token reaches more than one account. Name the account or site in the request, or store a default `S1_SCOPE`. See [scope.md](./scope.md). |
| `S1 Mgmt API: NOT configured` when you run the launcher by hand | No console token reached the server. Check `~/.local/bin/s1-secops-mcp-launch.sh status` and the profile in use. |
| A skill asks you to run `setup` | A value is missing. Run it in a terminal; never paste a token into a chat. |
| `outputFile` is refused because no folder is shared | Run `install --quick --output-dir <folder>` and import the new file, or add `S1_OUTPUT_DIR` = `<folder>` to the connector. |
| A skill is missing from the agent | Check it is published and enabled on the **Skills** page, and that the agent's **Skills** list is empty or includes it. |

For the server's own startup lines, run the launcher by hand: [docker.md → Troubleshooting](./docker.md#troubleshooting).

---

## Upgrading

1. **Connector.** Run the Step 1 command again. It fetches the current launcher, whose default image is the current release, and rewrites the import file with that tag (pass `--read-write`, `--output-dir` or `--profile` again if you use them). Remove the old `s1-secops-mcp` connector and import the file, or edit the connector and change the tag in **Arguments**. Image tags are immutable and nothing upgrades on its own, so an upgrade is always a deliberate edit.
2. **Skills.** Upload the ZIPs that changed in the release (the release notes list them, or replace all ten). For a skill you own, edit it, replace its files from the new ZIP, test it with **Try it** and **Publish**: everyone you shared it with moves to the update. Deleting a skill you own removes it for everyone it is shared with.
3. **Persona.** Replace `soc-analyst-operating-guide.md` in the agent's reference documents and publish the agent.

If you are several releases behind, [upgrading.md](./upgrading.md) lists what changed in each release. If you installed the earlier separate Quick package, see [Moving from the earlier Copilot or AWS Quick packages](./upgrading.md#moving-from-the-earlier-copilot-or-aws-quick-packages).

## Uninstall

In the Quick desktop app, remove the `s1-secops-mcp` connector under **Customize** > **Connectors**, delete the ten skills under **Customize** > **Skills**, and remove the persona file from your agent. Then remove the launcher, the Docker image and the stored credentials as in [installation.md](./installation.md#uninstall), and delete `~/s1-secops-mcp/aws-quick/` (Windows: `$HOME\s1-secops-mcp\aws-quick\`).

For a remote server, remove the cloud connector, then run the kit's `down` ([Tear down](./self-hosting-cloud.md#tear-down)) or follow [Remove it](./self-hosting-reverse-proxy.md#remove-it).

---

## The remote option

AWS Quick can also connect to a remote MCP server over HTTPS, which lets the web and mobile apps and shared use reach `s1-secops-mcp` without a local connector. That needs the [remote edition](./remote-server.md) of the server at an HTTPS address. Deploy it to AWS, Azure or Google Cloud with one script ([self-hosting-cloud.md](./self-hosting-cloud.md)), or run it [behind your own reverse proxy](./self-hosting-reverse-proxy.md). The full guide for AWS is [deploy/aws](../../../mcp/deploy/aws/README.md). Then skip Steps 1 and 2, connect as below, and continue from Step 3.

Quick offers two ways in:

- **Desktop app, remote local connector.** **Customize**, **Connectors**, **Create**, **Local connector**, type **Remote**: the server URL (for example `https://mcp.example.com/mcp`) and, for a server that uses API key authentication, the key as the bearer token. Only your desktop app uses it.
- **Cloud connector.** **Customize**, **Connectors**, **Create**, **Cloud connector**, **Model Context Protocol (MCP)**: the endpoint URL, then authentication. It needs an AWS Quick Enterprise subscription and can be shared. When the server uses API key authentication, choose custom header authentication with its key header (`x-api-key` by default). When the server signs people in with Okta, follow [Cloud connector with Okta](#cloud-connector-with-okta). The server also supports Microsoft Entra ID sign-in. Quick reaches the server over the public internet or, for a privately hosted server, through a Quick VPC connection.

The remote edition reads its credentials from the cloud platform's secret store (AWS Secrets Manager in the AWS kit), not your keychain, so the security model differs from the local connector: read [remote-server.md](./remote-server.md) before you deploy it. AWS reference: [local connectors](https://docs.aws.amazon.com/quick/latest/userguide/local-connectors.html), [MCP integration](https://docs.aws.amazon.com/quick/latest/userguide/mcp-integration.html).

### Cloud connector with Okta

Each person signs in to Okta from Quick. Their Okta groups decide whether they can read or also make changes, and the audit trail records who made each call. Set up the server and the Okta groups first: [Sign-in with Entra ID or Okta groups](./identity-providers.md#okta).

In Okta, use the native app from that guide, which has no client secret. Add `https://quick.aws.com/sn/oauthcallback` to its sign-in redirect URIs.

Then, in Quick:

1. Open **Customize**, **Connectors**, **Create**, **Cloud connector**, **Model Context Protocol**.
2. Enter a name, a description and the server address, which ends in `/mcp`. Leave both connection types on **Public network** for a server on the internet, then choose **Continue**.

   ![The connector form with a name, a description and the server address](images/aws-quick/01-connector-form.png)

3. Set **Auth configuration** to **Custom OAuth app**. You cannot change this later.
4. Enter the client id of the Okta app and tick **Public OAuth client**. Quick fills in the token and authorization URLs from the server. Check that they show your Okta domain, then choose **Continue**.

   ![Custom OAuth app with a client id, Public OAuth client ticked and the Okta addresses](images/aws-quick/02-custom-oauth-app.png)

5. Choose **Sign in** and finish the Okta sign-in in the browser, then return to Quick.
6. Under **Permissions**, review the read and write tools. With no VirusTotal or Shodan key, a read-only server shows everyone 42 tools. With write on, someone in the write group sees 76. Share the connector only if others need it.

The connector page then says **Connected and ready to use with your agents**. In a chat, name the connector in your first prompt, above all if you also have the local one:

> Use the SentinelOne SecOps connector. List the data sources in my tenant.

With write on, test a change:

> Use the SentinelOne SecOps connector. Create the lookup file /lookups/secops-check.csv with the content host,owner and one row test-host,test-owner. Read it back, delete it and confirm that it is gone.

![Quick reports that the lookup file was created, read back, deleted and confirmed gone](images/aws-quick/03-answer.png)

More prompts that check reads, writes and the audit trail are in [validation-prompts.md](./validation-prompts.md).

---

## Quick limits that apply

From AWS Quick's published limits ([usage limits](https://docs.aws.amazon.com/quick/latest/userguide/usage-limits.html), [agents](https://docs.aws.amazon.com/quick/latest/userguide/custom-agents.html), [MCP integration](https://docs.aws.amazon.com/quick/latest/userguide/mcp-integration.html)):

| Limit | Value | Effect here |
|---|---|---|
| Size of a skill | 6 MB | The build checks each ZIP against it |
| Agent instructions | 50,000 characters | Why the persona is a reference document |
| Reference documents per agent | 10 files, 50 MB in total, 100,000 characters of extracted text | The persona fits |
| Tools per MCP server connection (cloud connector) | 100 | Only the first 100 a server lists are registered |
| MCP operation timeout (cloud connector) | 5 minutes | A long-window PowerQuery can exceed it: narrow the window or slice the query |
| Local connector start timeout | 5 to 300 seconds, default 30 | Raise it to 120 if the first start times out |
