#!/usr/bin/env bash
# Double-click in Finder: install the SentinelOne SecOps MCP server and skills for Copilot, read-only.
# Runs install/install.sh in a Terminal window and keeps the window open at the end.
cd "$(dirname "$0")" || exit 1
# shellcheck source-path=SCRIPTDIR
. install/launcher-common.sh
run_installer "$@"
