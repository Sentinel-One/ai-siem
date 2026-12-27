# Install in Claude Code

This guide connects Claude Code to the `s1-secops-mcp` server and adds the ten SecOps skills. When you finish, you can ask Claude Code about your SentinelOne tenant in plain language.

You need two things: the server and the skills. The server is read-only until someone turns on write access.

When the install is done, go to the [Claude Code user guide](claude-code-user-guide.md) for prompts, worked examples and permissions.

- [Choose where the server runs](#choose-where-the-server-runs)
- [Option A: the server on your own computer](#option-a-the-server-on-your-own-computer)
- [Option B: a team server](#option-b-a-team-server)
- [Add the skills](#add-the-skills)
- [Check that it works](#check-that-it-works)
- [Update](#update)
- [Remove](#remove)
- [Troubleshooting](#troubleshooting)

## Choose where the server runs

| | On your own computer | Team server |
|---|---|---|
| Best for | One person | A team that shares one server |
| What you need | Docker, python3 and a console API token | The server's address, and your sign-in or an access key |
| Where the console token is kept | In your operating system's keychain | On the server. You never see it |
| How you prove who you are | Not needed: only you can start it | Okta or Entra ID sign-in, or an access key |
| Name in Claude Code | `s1-secops-mcp` | `s1-secops` in this guide |
| Systems | macOS, Linux and WSL | Any computer that runs Claude Code |

Set up one of them, not both. With two servers, Claude Code has two copies of each tool.

To host a team server, use [AWS, Azure or Google Cloud](self-hosting-cloud.md) or behind [your own reverse proxy](self-hosting-reverse-proxy.md). Then come back to [Option B](#option-b-a-team-server).

## Option A: the server on your own computer

### Before you start

- Install [Docker](https://docs.docker.com/get-docker/) and start it.
- Check that `claude --version` and `python3 --version` both work in your terminal. The installer uses both.
- On Linux, install `secret-tool` (`libsecret-tools` on Debian and Ubuntu, `libsecret` on Fedora and Arch) and unlock your keyring. WSL without a keyring uses Windows Credential Manager instead.
- Have your console URL and an API token ready. A service user with a read-only role is enough to investigate and hunt. [Credentials](credentials.md#the-values) lists each value and where to find it.

### Run the installer

Run this in your own terminal, not inside Claude Code. The installer asks for your API token, and it must not be typed into a chat.

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install --claude-code
```

The installer:

1. Copies the launcher to `~/.local/bin/s1-secops-mcp-launch.sh`.
2. Registers `s1-secops-mcp` with Claude Code for your user, so it is there in every folder.
3. Sets `MCP_TIMEOUT` to 120 seconds in `~/.claude/settings.json`, so Docker has time to start. A larger value is kept. The setting applies to every MCP server in Claude Code.
4. Downloads the server image.
5. Asks for your console URL, API token and the other values, if no token is stored yet. They go to your keychain. The Claude Code configuration holds no secrets.

Exit Claude Code and start it again. Claude Code starts the server itself, so you do not start anything in Docker.

On WSL, also turn on Docker Desktop's integration for your distribution: see [the WSL notes](installation.md#claude-code).

### Options

Add these to the `install --claude-code` command:

| Option | What it does |
|---|---|
| `--read-write` | Lets the tools change your tenant. Read [read-only.md](read-only.md) first |
| `--output-dir <folder>` | Shares a folder with the server, so that it can save large results as files |
| `--profile <name>` | Uses a separate set of stored credentials, for example for a second tenant |

Each run writes the entry again from the options you give. Repeat the options you want to keep.

## Option B: a team server

Use this when your team already hosts the [remote edition](remote-server.md) of the server. No server yet? Host it on [AWS, Azure or Google Cloud](self-hosting-cloud.md) or behind [your own reverse proxy](self-hosting-reverse-proxy.md) first. Ask them for the server's address, which ends in `/mcp`, and how you sign in.

### Sign in with Okta or Entra ID

**The administrator does this once.** Claude Code runs on the user's computer and holds no secret, so it needs an app registration for a public client, with this redirect URI:

```text
http://localhost:8798/callback
```

| | What to set up |
|---|---|
| Okta | A **Native Application** with the authorization code and refresh token grants and PKCE. Add the redirect URI exactly as shown, port included. Follow [the Okta steps](identity-providers.md#claude-code-vs-code-github-copilot-cli-gemini-cli-and-aws-quick) |
| Entra ID | An app registration for Claude Code, with the redirect URI on the **Mobile and desktop applications** platform and the server API's `mcp.access` delegated permission. The server API registration is in [these steps](copilot-studio.md#entra-id-app-registrations-oauth-20) |

Add the app's client ID to `MCP_OKTA_ALLOWED_CLIENT_IDS` or `MCP_ENTRA_ALLOWED_CLIENT_IDS` on the server. Then give your users the client ID and the server address.

**Each user does this.** Add the server, with your own client ID and address:

```bash
claude mcp add --transport http --client-id <client id> --callback-port 8798 s1-secops https://mcp.example.com/mcp
```

This adds the server for the current folder only. To have it in every folder, put `--scope user` after `claude mcp add`.

Then sign in from your terminal:

```bash
claude mcp login s1-secops
```

You can also sign in from inside Claude Code: type `/mcp`, choose `s1-secops` and follow the steps in your browser. Claude Code stores the sign-in and renews it for you.

If you work over SSH, or the computer has no browser, use `claude mcp login s1-secops --no-browser`. It prints an address. Open it on another computer, sign in, then paste the full address your browser ends on back into the terminal.

### Use an access key

Use this when the server accepts access keys instead of sign-in.

Put the key in the `S1_SECOPS_MCP_KEY` environment variable from your secret manager, and name the variable in a `.mcp.json` file in your project folder:

```json
{
  "mcpServers": {
    "s1-secops": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${S1_SECOPS_MCP_KEY}"
      }
    }
  }
}
```

Set the variable in the shell before you start Claude Code. Claude Code asks you to approve a server from `.mcp.json` the first time. The file holds no key, so your team can share it. Do not pass the key with `claude mcp add --header`: that saves it as plain text in the Claude Code configuration, and your shell may keep it in its history.

An access key is shared by whoever holds it, so the audit trail records the key and not the person. For access per person, use sign-in: see [identity-providers.md](identity-providers.md).

## Add the skills

The skills tell Claude how to use the tools well: which fields to check, which queries work and how to prove a detection. Type these inside Claude Code, one at a time:

```text
/plugin marketplace add Sentinel-One/ai-siem
```

```text
/plugin install s1-secops-skills@sentinelone
```

Restart Claude Code, or type `/reload-plugins`.

You can do the same from your terminal:

```bash
claude plugin marketplace add Sentinel-One/ai-siem
claude plugin install s1-secops-skills@sentinelone
```

## Check that it works

1. In your terminal, run `claude mcp list`. The server is listed as connected.
2. Run `claude plugin list`. It lists `s1-secops-skills@sentinelone`.
3. Start Claude Code and type `/mcp`. Choose the server to see its tools.

   ![The /mcp panel in Claude Code shows s1-secops connected, with its number of tools](images/claude-code/01-mcp-list.png)

   ![The list of tools that the s1-secops server gives Claude Code](images/claude-code/02-tools.png)

4. Ask a question that only reads:

   ```text
   List the data sources in my tenant.
   ```

5. For a fuller check of the server and every skill, ask:

   ```text
   smoke test s1 secops skills
   ```

The number of tools depends on the setup:

| Server | Tools |
|---|---|
| On your computer | 77, or up to 81 with VirusTotal and Shodan keys. The write tools are listed in read-only mode too, but they are refused |
| Team server, read access | 42, or up to 46 with the same keys |
| Team server, write access | 76, or up to 80 with the same keys |

## Update

**The server on your computer.** Run the [installer command](#run-the-installer) again. It gets the current launcher and image and keeps your stored credentials. Add `--read-write` and any other option you use again: without `--read-write`, the server goes back to read-only. Then restart Claude Code.

**A team server.** The person who runs it updates it: see [upgrading.md](upgrading.md#remote-edition). You change nothing. Start a new session afterwards.

**The skills.** In your terminal:

```bash
claude plugin marketplace update sentinelone
claude plugin update s1-secops-skills@sentinelone
```

Then restart Claude Code. To get updates without these commands, type `/plugin`, open the **Marketplaces** tab, choose `sentinelone` and turn on auto-update.

## Remove

**The server on your computer:**

```bash
claude mcp remove --scope user s1-secops-mcp
```

The launcher, the image and your stored credentials stay. To remove them too, follow [Uninstall](installation.md#uninstall), steps 3 to 6.

**A team server.** Sign out first, then remove it. Skip the first command if you use an access key.

```bash
claude mcp logout s1-secops
claude mcp remove s1-secops
```

If the server came from a `.mcp.json` file, delete its entry from that file.

**The skills:**

```bash
claude plugin uninstall s1-secops-skills@sentinelone
claude plugin marketplace remove sentinelone
```

Keep the marketplace if you use other plugins from it.

## Troubleshooting

Start with `claude mcp get s1-secops` (or `s1-secops-mcp`). It shows the server's settings and, when the connection fails, the reason.

### Adding the server

| Symptom | What to do |
|---|---|
| `Cannot add MCP server "s1-secops": not allowed by enterprise policy`, or another message that names your organisation or enterprise policy | Your company manages which MCP servers Claude Code may use. Ask your administrator to allow this server, and give them its address or the launcher command |
| The server was there and is now missing from `/mcp` | A company policy can remove it from the list without a message. Ask your administrator |
| The installer says that the `claude` CLI is not on PATH | It prints the `claude mcp add-json` command. Run that command in a terminal where `claude` works |
| `python3 is needed to register the server with Claude Code` | Install Python 3, then run the installer again |
| The installer did not ask for your token | It ran without a terminal, for example inside Claude Code. Run `~/.local/bin/s1-secops-mcp-launch.sh setup` in your own terminal |
| The server works in one folder only | It was added for that folder. Remove it, then add it again with `--scope user` |

### The server on your computer does not connect

| Symptom | What to do |
|---|---|
| The server shows as failed | Start Docker, then type `/mcp`, choose the server and select **Reconnect** |
| The connection times out | Run the installer again to get the current launcher and the 120 second timeout. More steps are in [docker.md](docker.md#troubleshooting) |
| Every tool fails with an authentication error | Run `~/.local/bin/s1-secops-mcp-launch.sh status` to see what is stored, without the secrets. Run `setup` to replace a value, then restart Claude Code |

### Sign-in to a team server fails

| Symptom | What to do |
|---|---|
| Okta or Entra ID refuses the redirect URI | The app must hold `http://localhost:8798/callback`, and the server must be added with `--callback-port 8798`. For Okta, every character must match, port included |
| `Incompatible auth server: does not support dynamic client registration` | The server was added without a client ID. Remove it, then add it again with `--client-id` and `--callback-port` |
| You sign in, but the server refuses you | Check that you are in a group that may read, and that the app's client ID is in the server's allowed list. See [identity-providers.md](identity-providers.md) |
| The browser shows a connection error after you sign in | Copy the full address from the browser and paste it into the prompt in Claude Code |
| Claude Code asks you to sign in again | Type `/mcp` and sign in, or run `claude mcp login s1-secops` |
| Sign-in never completes on a company network | A gateway may be changing the server's address. See below |

### A company gateway changes the server's address

Some companies send MCP traffic through a gateway that replaces the server's address with its own. Sign-in can then break, because the server's sign-in details name one address and Claude Code connects to another.

1. Run `claude mcp get s1-secops` and note the address.
2. Ask the server for its sign-in details:

   ```bash
   curl -s https://mcp.example.com/.well-known/oauth-protected-resource
   ```

3. Compare the `resource` value with the address from step 1. They must be the same.

If they differ, ask the people who run the gateway to pass this server through with its address unchanged. If the server itself reports the wrong address, the person who runs it sets `MCP_PUBLIC_URL` to its public address: see [remote-configuration.md](remote-configuration.md).

### The skills

| Symptom | What to do |
|---|---|
| The skills are not listed when you type `/` | Type `/reload-plugins`, or restart Claude Code. Then check `claude plugin list` |
| The marketplace cannot be added | Check that your computer can reach github.com. Your company may also limit which marketplaces you can add: ask your administrator |

For problems after the install, such as missing write tools or empty results, see [the user guide](claude-code-user-guide.md#troubleshooting).
