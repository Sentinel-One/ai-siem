# Gemini web app

The complete guide to running the SentinelOne SecOps skills in the Gemini web app. You connect Gemini to your own `s1-secops-mcp` server, then upload the ten skills as ZIP files.

When the install is done, the [Gemini user guide](gemini-user-guide.md) shows what to ask, with worked examples.

For Gemini CLI, which runs in a terminal, see [identity-providers.md](identity-providers.md#claude-code-vs-code-github-copilot-cli-gemini-cli-and-aws-quick).

- [Prerequisites](#prerequisites)
- [What the Gemini build contains](#what-the-gemini-build-contains)
- [Step 1: Set up Okta](#step-1-set-up-okta)
- [Step 2: Run the server](#step-2-run-the-server)
- [Step 3: Add the connector](#step-3-add-the-connector)
- [Step 4: Upload the skills](#step-4-upload-the-skills)
- [Step 5: Check the install](#step-5-check-the-install)
- [Using the skills](#using-the-skills)
- [Approvals](#approvals)
- [Write access](#write-access)
- [Troubleshooting](#troubleshooting)
- [Upgrading](#upgrading)
- [Uninstall](#uninstall)
- [Limits that apply](#limits-that-apply)
- [License and support](#license-and-support)

---

## Prerequisites

| Requirement | Notes |
|---|---|
| A Gemini account that can add custom connectors and upload skills | On a managed work device, your company may block custom connectors. Ask your administrator first |
| The remote edition of s1-secops-mcp at an HTTPS address that Gemini can reach | Gemini cannot start the local launcher. See [Step 2](#step-2-run-the-server) |
| An Okta custom authorization server and rights to add an app | See [Step 1](#step-1-set-up-okta) |
| A SentinelOne console API token for the server | A service user with a read-only role is enough to investigate and hunt. The token stays on the server; Gemini never receives it |

Tool results, including tenant data, are sent to Gemini. Your organisation's AI policy applies.

---

## What the Gemini build contains

The Gemini build is in the plugin's `dist/gemini/` folder ([ai-siem `plugins/s1-secops-skills/dist/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/dist)). Each ZIP holds one skill, with `SKILL.md` at the root.

Three skills keep part of their content in companion skills, so that each upload stays small. Upload a skill together with all of its companions.

| Skill | Companions | What the companions hold |
|---|---|---|
| `mgmt-console-api` | `mgmt-console-api-reference-part-1`, `mgmt-console-api-reference-part-2` | The console API reference: 843 operations between them |
| `hyperautomation` | `hyperautomation-actions-part-1`, `hyperautomation-actions-part-2` | The action library: 3,690 packaged actions between them |
| `detection-lab` | `detection-lab-planning-and-diff` | Query library evaluation, investigation planning, enrichment and the Detection Diff |
| `powerquery`, `sdl-api`, `sdl-dashboard`, `sdl-log-parser`, `sdl-solutions`, `soc-investigator`, `threat-hunter` | None | |

What each skill does is in [skills.md](skills.md).

### Hunts in the Gemini build

`threat-hunter` includes 399 of its 434 hunts. Gemini's upload scan refuses files that list suspicious domains and addresses, so 35 command-and-control and exfiltration hunts and the published indicator list are left out. `references/not-included-in-gemini.md` in the skill lists them, and the skill reports them as not covered. For an indicator sweep, give Gemini the indicators in your prompt.

---

## Step 1: Set up Okta

Follow [Okta](identity-providers.md#okta) in the sign-in guide. In short:

1. Create a read-only group and a read-write group, and add people.
2. Create an app integration for Gemini: **OIDC - OpenID Connect**, **Web Application**, with the authorization code and refresh token grants. Assign both groups to it.
3. On the custom authorization server, add the `mcp.access` scope, the `groups` claim and an access policy that covers the app.
4. Copy the app's **Client ID** and **client secret** for Step 3.

Keep the authorization server's issuer and audience, the client ID and the two group names: the server needs them in Step 2. The redirect URL comes later, in Step 3.

---

## Step 2: Run the server

Deploy the remote edition where Gemini can reach it over HTTPS, with the values from Step 1. It starts read-only.

- **AWS, Azure or Google Cloud:** one script per cloud ([self-hosting-cloud.md](self-hosting-cloud.md)). For example, on Google Cloud:

  ```bash
  mcp/deploy/gcp/deploy.sh up --project <project-id> --auth okta \
    --okta-issuer https://<okta domain>/oauth2/default --okta-audience <audience> \
    --okta-client-ids <client id> \
    --okta-read-groups "SecOps MCP Readers" --okta-write-groups "SecOps MCP Writers"
  ```

  AWS and Azure take the same `--okta-` options.
- **Your own host:** behind your reverse proxy, with Option B and its [Okta settings](self-hosting-reverse-proxy.md#authentication).

If other clients use the same server, keep their client ids in `MCP_OKTA_ALLOWED_CLIENT_IDS`, separated by commas. Every setting is in [remote-configuration.md](remote-configuration.md#caller-authentication).

Keep the server URL. It ends in `/mcp`, for example `https://mcp.example.com/mcp`.

---

## Step 3: Add the connector

1. In Gemini, open **Customize**, then **Connectors** ([gemini.google.com/customize/connectors](https://gemini.google.com/customize/connectors)), and choose **+ Custom**. The form **Connect to an MCP server** opens.
2. In **MCP server URL**, enter the server URL from Step 2. Beside **Additional settings**, choose **Show more**, then **Copy redirect URI**. That button appears only after you enter a URL.

   ![Gemini's custom connector form with a server URL, the client ID and secret fields and Copy redirect URI](images/gemini/01-connector-form.png)

3. In Okta, open the app integration and add that exact URL to its sign-in redirect URIs. Save the app.
4. Back in Gemini, enter the **Client ID** and **Client secret** from the Okta app, and choose **Next**. Gemini names the connector itself, for example **S1 Secops MCP**, as in the pictures here. This guide calls it `SentinelOne SecOps`: pick the name that your Gemini shows.
5. Sign in with an Okta user who is in the read-only or the read-write group. If Okta asks for consent, check the app name and allow access.
6. Check that the connector is connected and lists the server's tools under **Available actions**. Gemini shows each tool name as words: `uam_list_alerts` is **Uam list alerts**.

   ![The connected connector in Gemini, with its list of read-only tools](images/gemini/04-connector-connected.png)

Gemini shows a redirect URL for each connector. If you add the connector again, copy the URL from the form again and check that Okta has it.

When you connect again, Gemini can first ask you to tick *I understand and accept the security and privacy risks of connecting this custom app*. Check that the server URL is yours, then tick it.

---

## Step 4: Upload the skills

Repeat these steps for each ZIP in `dist/gemini/`, companions included:

1. Open **Customize**, then **Skills**.
2. Choose **Create**, then **Upload**, and pick one ZIP. Do not unpack or change it.
3. Wait for the review page.
4. Choose **Create** at the top right. **Add files**, beside it, opens a different dialog.

   ![The review page for an uploaded skill, with Create at the top right and Add files beside it](images/gemini/05-skill-upload.png)

5. Check that the skill is listed under **Installed**.

   ![The Skills page in Gemini, with the uploaded skills and their companions under Installed](images/gemini/06-skills-list.png)

A large skill may need a second try.

---

## Step 5: Check the install

Turn on **Task** mode with the switch under the prompt box. Then try one prompt of each kind. None of them changes your tenant. Replace each `@name` by typing `@` and picking the entry from the list.

![The Gemini prompt box in Task mode, with a skill and the SentinelOne SecOps connector picked with @](images/gemini/07-task-mode.png)

| What it checks | Prompt | What to expect |
|---|---|---|
| The connector | `@SentinelOne SecOps` List the data sources in my tenant. | A call to `powerquery_enumerate_sources` and the list of sources |
| A skill with the connector | `@powerquery` `@SentinelOne SecOps` Count process creation events by endpoint for the last 24 hours. Show the query. | The query and a table of endpoints |
| A skill script | `@powerquery` Run `scripts/pq_lint.py` on this query and show its output: `event.type='Process Creation' \| head 10` | A lint error: `head` is not a PowerQuery command |
| The API reference | `@mgmt-console-api` `@mgmt-console-api-reference-part-1` Describe the API operation that disconnects an agent from the network. Do not call it. | `POST /web/api/v2.1/agents/actions/disconnect` with its body fields |
| The action library | `@hyperautomation` `@hyperautomation-actions-part-2` Find the packaged action that posts a message to Slack. | **Post Message**, with its action id and integration id |

---

## Using the skills

- **Use Task mode.** Skills that have scripts run only in Task mode. Chat mode refuses them, or answers without the skill. Gemini goes back to Chat mode in each new chat, so turn on Task mode every time.
- **Pick the skill and the connector in every prompt**, follow-ups included. Type `@` and pick the skill, then type `@` and pick the connector.
- **Pick the exact skill row.** The list also matches words in descriptions, so check the name before you choose.
- **Add a companion when a step needs it.** Pick it with `@` in the same chat. The skill's text says which companion holds what.
- **Look in both parts.** Each lookup script searches only the part it belongs to. When you look up an operation or an action that is in the other part, the result names that part. For the console API, `references/endpoint-list.md` in the skill lists all 843 operations and the part that documents each one.
- **Let Gemini load the files.** Only `scripts/` is on disk at the start of a task. `SKILL.md` tells Gemini which folders to load before it runs a script. If a script says that a file is missing, ask Gemini to load that folder and run the script again.
- **Tenant calls go through the connector.** Scripts have no internet access. They check queries, search reference data and plan work.
- **Large results come back in pages.** A remote server has no folder of yours to write to. Ask for fewer rows or a shorter time range.

What to ask each skill, with worked examples, is in the [Gemini user guide](gemini-user-guide.md). More prompts are in [example-prompts.md](example-prompts.md).

---

## Approvals

You choose which tools Gemini asks about. Open the connector under **Customize** > **Connectors**. Under **Available actions**, set each tool, or a whole group such as **Read only**, to one of these:

- **Allow:** Gemini runs the tool without asking. Use it for tools that only read. `powerquery_run` and `s1_api_post` can also change things, so Gemini treats them as tools that write, and asks even when the call only reads.
- **Always ask:** Gemini asks each time. Use it for every tool that can change your tenant.

Check these settings before you turn on write access.

When Gemini asks, expand the tool name to see the target and the values it will send. Then choose:

| Choice | When to use it |
|---|---|
| **Don't allow** | The target or the values are not what you asked for |
| **Allow once** | The safer choice for anything that changes your tenant, because you check each change |
| **Always allow** | Read-only tools that you use often |

---

## Write access

The server decides who can make changes. You cannot turn write access on in Gemini: the settings under [Approvals](#approvals) only decide when Gemini asks you.

1. The person who runs the server sets `S1_READ_ONLY=false`. With the cloud kits, use `--read-only false` (AWS and Azure) or `--read-write` (Google Cloud).
2. An Okta administrator adds the user to the group in `MCP_OKTA_WRITE_GROUPS`.
3. The user starts a new chat. If the write tools do not appear, sign in to the connector again: a change of group takes effect with the next access token.

A user with read-write access sees more tools than a user with read-only access. A read-only user still sees a few tools that can both read and write, such as `powerquery_run`, and the server refuses their write forms. The role of the console API token on the server is still the outer limit. Read [Write access](remote-security.md#write-access) before you turn it on.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Gemini does not let you add a custom connector | Your company may block custom connectors on managed work devices. Ask your administrator |
| **Copy redirect URI** is not in the form | Enter the server URL first, then choose **Show more** |
| Okta refuses the redirect URI at sign-in | Choose **Copy redirect URI** under **Show more** in the connector form, and add the address to the Okta app exactly as copied |
| Okta signs you in, but the server refuses you | Check that you are in a read or write group, that group names match exactly, and that the app's client id is in `MCP_OKTA_ALLOWED_CLIENT_IDS` |
| A 401 error part way through a chat | Send the prompt again. If the error comes back, sign in to the connector again |
| `Couldn't upload the skill. Try again.` | Try again. A large skill may need a second try |
| `The skill did not pass the security scan` | Upload the ZIP from `dist/gemini/` unchanged. The ZIPs for other clients are not built for Gemini |
| The skill is not under **Installed** after an upload | Choose **Create** at the top right of the review page. **Add files** opens a different dialog |
| Gemini says that it cannot run the skill | Turn on **Task** mode and send the prompt again |
| Gemini answers without the skill or without tenant data | Pick the skill and the connector with `@` in that prompt, even in a follow-up |
| A script says that a file is missing | Ask Gemini to load that folder from the skill and run the script again |
| An API operation or a packaged action is not found | Add the other companion to the chat and look there |
| Write tools are missing, or a change is refused as read-only | You are in the read-only group, or the server is read-only. See [Write access](#write-access) |
| Gemini makes a change without asking | Set that tool to **Always ask**. See [Approvals](#approvals) |
| A tool returns `scope_required` | The server's token reaches more than one account. Name the account or site in the prompt. See [scope.md](scope.md) |

---

## Upgrading

1. **Server.** Upgrade it as in [upgrading.md](upgrading.md#remote-edition).
2. **Skills.** Open each installed skill, choose **Replace** and pick its ZIP from the later release. **Replace** also takes a ZIP with a different name, so check that you picked the right one. Replace a skill and its companions together.
3. Start a new chat.

---

## Uninstall

1. In Gemini, delete the skills under **Customize** > **Skills** and remove the connector.
2. In Okta, remove the app integration, and take its client id out of `MCP_OKTA_ALLOWED_CLIENT_IDS`.
3. If nothing else uses the server, remove it: `down` for a [cloud kit](self-hosting-cloud.md), or [Remove it](self-hosting-reverse-proxy.md#remove-it) for your own host. Then revoke its console API token.

---

## Limits that apply

Google documents these limits for an uploaded skill ([create and use skills](https://support.google.com/gemini/answer/17094296), [skill upload requirements](https://support.google.com/gemini/answer/18977944)). Every ZIP in the Gemini build is within them.

| Limit | Value |
|---|---|
| Files in a skill | 100 |
| Total size | 100 MB |
| Skill name | 64 characters |
| Skill description | 1,024 characters |

---

## License and support

The skills, the server and this guide are open source under AGPL-3.0 ([LICENSE](../../../LICENSE)), as is and without warranty. This is a community project and not a formal SentinelOne product.

Google and Gemini are trademarks of Google LLC. Okta is a trademark of Okta, Inc. They are used only to identify the products these tools work with; no affiliation with or endorsement by those owners is implied.
