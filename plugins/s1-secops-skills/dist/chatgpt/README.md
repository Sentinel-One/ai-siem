# SentinelOne SecOps skills for ChatGPT

s1-secops-skills 1.7.11, plugin 1.4.19. Built by `s1-secops-skills-plugin/scripts/build.sh`; do not edit these files by hand.

The complete guide (server and sign-in setup, write access, upgrades, troubleshooting) is [ChatGPT and Codex](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/chatgpt.md). For everyday use, see the [ChatGPT user guide](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/chatgpt-user-guide.md).

| File | Use it for |
|---|---|
| `s1-secops-skills-chatgpt-plugin.zip` | All ten skills as one plugin, to upload to ChatGPT |
| `s1-secops-skills-chatgpt-workspace.zip` | The same plugin for an admin to publish to a workspace. ChatGPT does not accept this file as an upload |
| `skills/<skill>.zip` | The ten skills, one ZIP each, to upload only some of them |
| `instructions.md` | Short operating instructions to paste into a ChatGPT project |
| `AGENTS.md` | Short operating guide for Codex and Grok Build |

## Before you start

ChatGPT on the web connects to the remote edition of s1-secops-mcp at a public HTTPS address, with sign-in through an identity provider such as Okta. It does not accept an access key. To run your own server, see [Remote edition](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/remote-server.md) and [Self-hosting in the cloud](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/self-hosting-cloud.md).

A personal ChatGPT Plus account can upload the skills. In a company workspace, an admin decides who may upload them.

Codex does not need these files, apart from `AGENTS.md`. It installs the same plugin as Claude Code. The guide has the commands.

## Upload the skills

1. In ChatGPT, open **Plugins** from the sidebar, choose **Add**, then **Upload plugin archive**, and pick `s1-secops-skills-chatgpt-plugin.zip`. Do not unpack it. Some accounts show **Add ZIP file** or **Upload plugin** instead.
2. Wait for the scan to finish, and check that the **Skills** tab lists all ten. If a skill is marked **Needs Review**, read the details before you use it.

To upload only some skills, open the **Skills** tab, choose **Add**, then **Upload from your computer**, and pick one ZIP from `skills/`. Repeat for each skill.

## Publish the plugin to a workspace

A workspace admin can publish all ten skills in one step. This needs the ChatGPT desktop app and the Codex CLI.

1. Unzip `s1-secops-skills-chatgpt-workspace.zip`. It makes one folder, `s1-secops-skills`.
2. From the folder that holds it, run:

   ```bash
   codex plugin marketplace add ./s1-secops-skills
   ```

3. Restart the ChatGPT desktop app, open the plugins directory, choose **SentinelOne SecOps** and install the plugin.
4. Open [ChatGPT Plugins](https://chatgpt.com/plugins), select **Personal**, open the three-dot menu of the plugin and choose **Publish**. Pick the workspace roles that may use it.

The plugin holds the skills only. Connect the server separately, because its address is your own.

## Add the instructions

Create a ChatGPT project for SecOps work and paste `instructions.md` into its instructions. For Codex or Grok Build, copy `AGENTS.md` into the folder where you do SecOps work.

The server is read-only by default. The person who runs it turns write access on and chooses who may write.

## License and support

Open source under AGPL-3.0, and community supported. It is not a formal SentinelOne product.
