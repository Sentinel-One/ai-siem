#!/usr/bin/env bash
# DIRTYWRAP / CVE-2026-145930
# Purpose: Collect Linux kernel and kTLS exposure indicators.
# Scope: SentinelOne RemoteOps Linux endpoint discovery.
# Safety: Read-only; no module loading, updates, or configuration changes.

set +e

echo "=== DIRTYWRAP DISCOVERY ==="
echo "HOSTNAME=$(hostname -f 2>/dev/null || hostname)"
echo "TIMESTAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "KERNEL=$(uname -r)"
echo "ARCH=$(uname -m)"

if [ -r /etc/os-release ]; then
    . /etc/os-release
    echo "OS_ID=${ID:-unknown}"
    echo "OS_VERSION=${VERSION_ID:-unknown}"
    echo "OS_PRETTY=${PRETTY_NAME:-unknown}"
fi

echo "=== KTLS CONFIGURATION ==="

KERNEL_CONFIG="/boot/config-$(uname -r)"

if [ -r "$KERNEL_CONFIG" ]; then
    grep -E '^CONFIG_TLS=|^# CONFIG_TLS is not set' \
        "$KERNEL_CONFIG"
elif [ -r /proc/config.gz ] && command -v zcat >/dev/null 2>&1; then
    zcat /proc/config.gz |
        grep -E '^CONFIG_TLS=|^# CONFIG_TLS is not set'
else
    echo "CONFIG_TLS=UNKNOWN"
fi

echo "=== KTLS MODULE ==="

if grep -q '^tls ' /proc/modules 2>/dev/null; then
    echo "TLS_LOADED=YES"
else
    echo "TLS_LOADED=NO"
fi

if command -v modinfo >/dev/null 2>&1; then
    MODULE_PATH=$(modinfo -F filename tls 2>/dev/null)
    if [ -n "$MODULE_PATH" ]; then
        echo "TLS_MODULE_AVAILABLE=YES"
        echo "TLS_MODULE_PATH=$MODULE_PATH"
    else
        echo "TLS_MODULE_AVAILABLE=UNKNOWN"
    fi
else
    echo "TLS_MODULE_AVAILABLE=UNKNOWN"
fi

echo "=== KERNEL PACKAGES ==="

if command -v rpm >/dev/null 2>&1; then
    rpm -q kernel 2>/dev/null || true
elif command -v dpkg-query >/dev/null 2>&1; then
    dpkg-query -W 'linux-image*' 2>/dev/null || true
fi

echo "=== VENDOR ADVISORY ==="

if command -v dnf >/dev/null 2>&1; then
    dnf -q --cacheonly updateinfo list --all \
        --cve CVE-2026-145930 2>/dev/null ||
        echo "ADVISORY_QUERY_UNAVAILABLE"
else
    echo "ADVISORY_QUERY_NOT_SUPPORTED"
fi

echo "=== END DISCOVERY ==="