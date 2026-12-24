# Shared by the double-click launchers (*-macOS.command) in the folder above this one.
# shellcheck shell=bash

pause_and_exit() {
  echo
  read -r -p "Press Return to close this window. " _ || true
  exit "$1"
}

# Docker Desktop that is installed but not running is started, and the launcher waits for it.
start_docker() {
  command -v docker >/dev/null 2>&1 || {
    echo "Docker is not installed. Install Docker Desktop from https://www.docker.com/products/docker-desktop/ and run this again."
    pause_and_exit 1
  }
  docker info >/dev/null 2>&1 && return 0
  if [ "$(uname -s)" = Darwin ] && open -a Docker 2>/dev/null; then
    echo "Starting Docker Desktop..."
    for _ in $(seq 1 60); do
      sleep 3
      docker info >/dev/null 2>&1 && return 0
    done
  fi
  echo "Docker is not running. Start Docker Desktop and run this again."
  pause_and_exit 1
}

run_installer() {
  start_docker
  local rc=0
  install/install.sh "$@" || rc=$?
  echo
  if [ "$rc" = 0 ]; then echo "Finished."; else echo "Stopped with an error (exit code $rc). The messages above say why."; fi
  pause_and_exit "$rc"
}
