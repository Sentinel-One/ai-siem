# SentinelOne SecOps skills for the Gemini web app

s1-secops-skills 1.7.10. Built by `s1-secops-skills-plugin/scripts/build.sh`; do not edit these files by hand.

The complete guide (server and Okta setup, write access, using the skills, troubleshooting and upgrades) is [Gemini web app](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/gemini.md).

This folder holds 15 ZIPs, each with `SKILL.md` at the root: the ten skills and their companion skills. A companion carries reference data or scripts that its skill needs. Upload a skill together with all of its companions.

<!-- markdownlint-disable MD055 MD056 -->

| Skill | Companions to upload with it |
|---|---|
| `mgmt-console-api.zip` | `mgmt-console-api-reference-part-1.zip` and `mgmt-console-api-reference-part-2.zip` |
| `powerquery.zip` | None |
| `sdl-api.zip` | None |
| `sdl-dashboard.zip` | None |
| `sdl-log-parser.zip` | None |
| `sdl-solutions.zip` | None |
| `hyperautomation.zip` | `hyperautomation-actions-part-1.zip` and `hyperautomation-actions-part-2.zip` |
| `soc-investigator.zip` | None |
| `threat-hunter.zip` | None |
| `detection-lab.zip` | `detection-lab-planning-and-diff.zip` |

## Before you start

Gemini needs the remote edition of s1-secops-mcp at an HTTPS address, with sign-in through an identity provider such as Okta. It cannot start the local launcher. To run your own server, see [Remote edition](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/remote-server.md) and [Self-hosting in the cloud](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/self-hosting-cloud.md). For the Okta settings, see [Sign-in with Entra ID or Okta groups](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/identity-providers.md#okta).

On a managed work device, your company may block custom connectors.

## Install

1. **Connector.** In Gemini, open **Customize**, then **Connectors**, and add a custom connector with your server's URL, ending in `/mcp`. Under **Show more**, copy the redirect URL and add that exact URL to the sign-in redirect URIs of your Okta app. Enter the client ID and client secret from the Okta app, save the connector and sign in.
2. **Skills.** Open **Customize**, then **Skills**. Choose **Create**, then **Upload**, and pick one ZIP. Wait for the review page, then choose **Create** at the top right. **Add files**, beside it, opens a different dialog. Check that the skill is listed under **Installed**. Repeat for each ZIP.

To update a skill, open it, choose **Replace** and pick the ZIP from the later package.

## Use

- Turn on **Task** mode with the switch under the prompt box. Skills that have scripts do not run in Chat mode.
- In every prompt, follow-ups included, type `@` and pick the exact skill, then type `@` again and pick the connector.
- When a step needs a companion, add it to the same chat with `@`.
- Scripts have no internet access. Calls to your tenant go through the connector.
- When Gemini asks to run a tool, expand the tool name to see the target. **Allow once** is the safer choice for anything that changes your tenant.

The server is read-only by default. The person who runs it turns write access on and chooses who may write.

`threat-hunter` includes 384 of its 418 hunts here. `references/not-included-in-gemini.md` in the skill lists the others, and the skill reports them as not covered.

## License and support

Open source under AGPL-3.0, and community supported. It is not a formal SentinelOne product.
