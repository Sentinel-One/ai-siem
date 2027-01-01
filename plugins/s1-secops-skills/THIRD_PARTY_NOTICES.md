# Third-Party Notices and Attributions

**Product:** SentinelOne SecOps MCP container image (`sentinelone/secops-mcps`), the s1-secops-mcp server, and the s1-secops-skills plugin
**Applies to:** image 1.6.0 and later, s1-secops-mcp 1.6.0 and later, plugin 1.4.0 and later
**Last reviewed:** 2026-11-05

This document identifies the third-party software bundled with this product, the license that governs each component, and the third-party services the product can connect to. It is provided to satisfy the attribution requirements of those licenses and to inform users of the terms that apply when they use those services.

The image bundles no third-party MCP server. Purple AI, VirusTotal and Shodan are reached by tools that are part of s1-secops-mcp itself.

---

## 1. Important notices

### 1.1 Third-party services

s1-secops-mcp includes optional built-in tools that send queries to services operated by third parties. Each tool is listed only when the user has stored the key for that service.

| Service | Tools | What is sent | Credential |
|---|---|---|---|
| VirusTotal | `ti_vt_lookup`, `ti_vt_relationship` | File hashes, IP addresses, domains and URLs that the user or the AI assistant submits for enrichment | `VIRUSTOTAL_API_KEY`, supplied by the user |
| Shodan | `ti_shodan_host`, `ti_shodan_dns` | IP addresses and hostnames | `SHODAN_API_KEY`, supplied by the user |

When you use these tools:

- Requests are made directly from your environment to the service provider under **your own API key and account**. SentinelOne does not proxy, store, or receive these requests or their results.
- Your use of each service is governed by **that provider's terms of service, acceptable-use policy, and privacy policy**, including any limits on commercial use, rate limits, attribution, and redistribution of results. You are responsible for holding a valid subscription appropriate to your use and for complying with those terms.
  - VirusTotal terms of service: <https://docs.virustotal.com/docs/terms-of-service>
  - Shodan terms of service: <https://static.shodan.io/legal/terms.html>
- Indicators submitted to a public threat-intelligence service may become visible to that provider and, depending on the provider's policies and your subscription, to its other users. Do not submit confidential data (internal hostnames, private file contents, personal data) unless your agreement with the provider and your organisation's policies permit it.
- Results returned by these services are third-party data. SentinelOne makes no representation as to their accuracy, completeness, or fitness for any purpose.

`purple_ai_query` and the other s1-secops-mcp tools call your own SentinelOne console with your console API token.

### 1.2 Non-affiliation

The built-in VirusTotal and Shodan tools call those services' public APIs. Their inclusion does not imply that VirusTotal, Shodan, or their respective owners sponsor, endorse, or are affiliated with SentinelOne or this product, nor that SentinelOne is a reseller of or partner for those services.

### 1.3 Trademarks

SentinelOne®, Singularity™ and Purple AI™ are trademarks or registered trademarks of SentinelOne, Inc. in the United States and other countries. VirusTotal® and Shodan® are registered trademarks of their respective owners. All other product names, logos, and brands are the property of their respective owners. Use of these names is for identification purposes only and does not imply endorsement.

### 1.4 No warranty

Third-party components are provided by their authors "AS IS", without warranty of any kind, as stated in their licenses below. Nothing in this document modifies the terms of your agreement with SentinelOne.

---

## 2. Bundled components

What the image you are running contains is printed by `docker run --rm sentinelone/secops-mcps:<version> versions`.

| Component | Version / source | License | Copyright | Location in the image |
|---|---|---|---|---|
| s1-secops-mcp | This repository, `mcp/s1-secops-mcp/`. No runtime dependencies. | GNU AGPL-3.0 | SentinelOne, Inc. and contributors | `/app/s1-secops-mcp/` (license: `/usr/share/doc/secops-mcps/LICENSE`) |
| Node.js runtime | Copied from the `gcr.io/distroless/nodejs24-debian13` image, pinned digest | MIT and bundled third-party licenses (<https://github.com/nodejs/node/blob/v24.x/LICENSE>) | Node.js contributors | `/nodejs/` |
| Python runtime | `cgr.dev/chainguard/python` base image, pinned digest | PSF-2.0 | Python Software Foundation | `/usr/bin/python3` and its standard library |
| Wolfi packages | From the Chainguard base: glibc, libgcc, libstdc++, OpenSSL, zlib, the CA certificate bundle, and the libraries Python uses (among them expat, libffi, mpdecimal, sqlite, xz, bzip2, readline, ncurses, gdbm) | Various (LGPL-2.1-or-later for glibc, GPL-3.0-or-later with the GCC runtime exception for libgcc and libstdc++, Apache-2.0 for OpenSSL, MPL-2.0 and MIT for the CA bundle and zlib, and others) | Their respective authors | Recorded per package in the SBOM below |

The image has no shell and no package manager. Node runs the server; Python runs the skills' audited offline scripts in a sandbox.

A complete, machine-readable inventory of every package in the image, with its version and declared license, is attached to each published image as an SPDX SBOM attestation:

```bash
docker buildx imagetools inspect sentinelone/secops-mcps:<version> --format '{{ json .SBOM }}'
```

### 2.1 Source code availability (AGPL-3.0)

s1-secops-mcp is licensed under the GNU Affero General Public License v3.0. Its complete corresponding source is published in the public SentinelOne AI SIEM repository at <https://github.com/Sentinel-One/ai-siem/tree/main/mcp/s1-secops-mcp>, with the release matching the version printed by the image's `versions` command. The full license text is in `LICENSE` at the root of that repository and at `/usr/share/doc/secops-mcps/LICENSE` in the image.

### 2.2 Content in the s1-secops-skills plugin

| Content | Source | License | Copyright | Location in the plugin |
|---|---|---|---|---|
| Agentic attack framework hunts (`ag_*` in the threat-hunter hunt library) and the agentic attack framework indicator list, adapted from its rules, hunts and feeds | agentic-attack-detections, <https://github.com/ThreatDefence/agentic-attack-detections> | MIT | ThreatDefence Pty Ltd and contributors | `threat-hunter/assets/hunts/`, `threat-hunter/assets/iocs/` (license: `threat-hunter/assets/iocs/LICENSE-agentic-attack-detections`) |

---

## 3. License texts

### 3.1 s1-secops-mcp

GNU Affero General Public License, version 3. See `LICENSE` at the repository root or `/usr/share/doc/secops-mcps/LICENSE` in the image.

### 3.2 Node.js and Debian packages

The Node.js license, with the licenses of the components Node.js bundles, is at <https://github.com/nodejs/node/blob/v24.x/LICENSE>. Each Debian package's copyright and license text is in `/usr/share/doc/<package>/copyright` in the image.

### 3.3 agentic-attack-detections

MIT License. See `threat-hunter/assets/iocs/LICENSE-agentic-attack-detections` in the plugin.

---

Questions about this notice: open an issue at <https://github.com/Sentinel-One/ai-siem/issues>.
