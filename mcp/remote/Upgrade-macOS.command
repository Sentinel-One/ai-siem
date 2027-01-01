#!/usr/bin/env bash
# Double-click in Finder: upgrade to the version in this folder (new MCP server and skills), keeping your settings.
# Runs install/install.sh --upgrade in a Terminal window and keeps the window open at the end.
cd "$(dirname "$0")" || exit 1
# shellcheck source-path=SCRIPTDIR
. install/launcher-common.sh
run_installer --upgrade "$@"
