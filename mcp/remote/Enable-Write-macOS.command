#!/usr/bin/env bash
# Double-click in Finder: give the installed server write access (asks you to type WRITE to confirm).
# Runs install/install.sh --enable-write in a Terminal window and keeps the window open at the end.
cd "$(dirname "$0")" || exit 1
# shellcheck source-path=SCRIPTDIR
. install/launcher-common.sh
run_installer --enable-write "$@"
