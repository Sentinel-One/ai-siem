# Playbook: PQC readiness (cryptographic exposure)

Show where quantum-vulnerable cryptography sits in the fleet and how far migration to
post-quantum cryptography (PQC) has gone. There are two layers, and the first needs nothing new:

- **Runtime (EDR only).** Native EDR telemetry shows which processes load end-of-life crypto
  libraries, export private keys, force legacy algorithms, generate keys by family, or rewrite
  crypto configuration. No collector is needed.
- **Inventory (RemoteOps).** Read-only Data Collection scripts list certificates, keys, SSH and TLS
  key-exchange configuration and crypto library versions on each host. RemoteOps delivers the
  results straight into the Data Lake (see `remoteops-to-sdl.md`), and a dashboard reports exposure,
  migration progress and deadlines.

Tools: the `powerquery_run`, `sdl_create_dashboard` and `s1_api_*` tools in s1-secops-mcp.
Delivery mechanics, permissions and troubleshooting: `references/remoteops-to-sdl.md`. Read it
before the inventory steps.

## Invocation prompt (natural language)

> "Show me our post-quantum exposure."
>
> "Deploy the PQC dashboard for `<site>` and run the crypto inventory on three test endpoints."
>
> "Which hosts still load OpenSSL 1.x?"

## Parameters (ask few; default the rest)

| Parameter | Default | Ask? |
|---|---|---|
| Scope | the site the user names | yes when the token sees more than one site |
| Layer | runtime first, then offer inventory | yes, one word: runtime only, or runtime and inventory |
| Pilot endpoints | three, one per OS (Windows, Linux, macOS) | yes: inventory runs only on endpoints the user names |
| Scripts | the Crypto Inventory scripts in the RemoteOps library | only when the library does not offer them (see step 4) |
| Data Export Profile | the profile whose destination is this Data Lake | yes when there is more than one |
| Keyword | `crypto-inventory` | no |
| Script timeout | 600 s | no (never below 540 s) |
| Detection drafts | not deployed | yes, after the dashboard returns data |
| Dashboard window | 7 days on the inventory tabs | no; it must be longer than the scan schedule |

## Steps

1. **Runtime check (read-only).** Run the runtime queries below over 7 days in the scope. Report
   each count, zeros included. Zero rows on private-key export is the expected result, so say so.
2. **Dashboard.** Create the PQC dashboard from the SDL dashboard library when the console offers
   it, or deploy its JSON with `sdl_create_dashboard` (private, scoped to the site). It has three
   tabs: Runtime overview (EDR only), RemoteOps inventory and Migration planning. Runtime panels
   fill at once; the other two tabs stay empty until step 5 lands data. Run every panel query once
   in the scope before you share the dashboard (`sdl-dashboard`, query performance rules).
3. **Offer the inventory.** Explain what it reads (certificates, public keys, SSH and TLS
   key-exchange settings, crypto library versions; never private keys, PEM blocks, passwords or
   command lines) and that it needs RemoteOps (`remoteops-to-sdl.md`, prerequisites). Continue only
   on the user's yes, naming the pilot endpoints.
4. **Pick the scripts.** List the library scripts (`GET /web/api/v2.1/remote-scripts` with
   `query: "crypto"`). The built-in library scripts are **Crypto Inventory (Windows)** (PowerShell
   5.1+) and **Crypto Inventory (Linux/macOS)**, both `dataCollection` with a 600 s timeout and
   creator `SentinelOne`. If the console does not list them, tell the user, and upload the
   collectors they provide as Data Collection scripts (Linux and macOS share one upload; keep LF
   line endings; the Windows file name ends in `.ps1`). Never use Action scripts. The Linux and
   macOS script needs Python 3.7+ and OpenSSL from the OS; a host without them reports a `FAILED`
   summary.
5. **Run on the pilot endpoints.** Use the execute call in `remoteops-to-sdl.md` with
   `outputDestination: "SingularityXDR"`, the Data Export Profile id, a keyword, a 600 s timeout
   and the explicit agent ids. Never target a whole site or OS. Scans take up to 420 s and then
   write the results file.
6. **Prove it landed.** Run the landing and coverage queries below. Every pilot endpoint must have a
   summary record with an `agent.uuid`. Judge delivery by the records, not by the task status
   (`remoteops-to-sdl.md`, Known constraints).
7. **Walk the dashboard.** Widen the window past the scan time and read the three tabs with the
   user: exposure (hosts and distinct keys that are quantum-vulnerable), migration progress (scanned,
   PQ-capable libraries, PQ or hybrid key exchange, PQ or hybrid keys), and planning (role and
   assumption, certificate expiry year, long-lived certificates, CNSA tier).
8. **Optional detections.** After the dashboard returns data, offer the scheduled rule drafts
   below. Create them disabled, prove each one with `detection-testing.md`, then enable on the
   user's yes.
9. **Expand (optional).** Larger rollouts go through Hyperautomation: a preflight workflow that runs
   the guardrail check, then a dispatch workflow, in batches of at most 25 explicit agents and at
   most 9 batches per workflow, with approval required (`hyperautomation`). Manual first; a weekly
   schedule only after the pilot passes.
10. **Report.** Counts per runtime panel, hosts scanned against hosts targeted, scan status mix,
    the top quantum-vulnerable algorithms and roles, and what is still unscanned.

## Queries

### Runtime (EDR)

Hosts loading end-of-life OpenSSL 1.x (no PQC path):

```text
dataSource.name = 'SentinelOne' dataSource.category = 'security' event.type = 'Module Load'
  (module.path contains 'libcrypto-1_1' or module.path contains 'libssl-1_1'
   or module.path contains 'libcrypto-1_0' or module.path contains 'libeay32.dll'
   or module.path contains 'ssleay32.dll')
| group total = estimate_distinct(agent.uuid)
| limit 1
```

Private-key export tooling, processes forcing legacy algorithms, key generation by family and the
rare-writer pattern for crypto configuration are in `powerquery/examples/investigations.md`,
section "Cryptography".

### Landing and coverage (inventory)

Records by type for the run (`<parentTaskId>` is returned by the execute call):

```text
dataSource.name = 'SentinelOne' event.type = 'RemoteOps Scripts' crypto_marker = 's1_crypto_inventory'
  task.parentId = '<parentTaskId>'
| group records = count(), agents = estimate_distinct(agent.uuid) by crypto_record_type
| sort -records
| limit 10
```

Scan status by platform (`COMPLETE_BOUNDED`, `PARTIAL`, `FAILED`):

```text
dataSource.name = 'SentinelOne' event.type = 'RemoteOps Scripts' crypto_marker = 's1_crypto_inventory' crypto_record_type = 'summary'
| group agents = estimate_distinct(agent.uuid), scans = count(),
        last_scan = simpledateformat(newest(timestamp), 'yyyy-MM-dd HH:mm:ss z', 'UTC')
  by status = crypto_scan_status, platform = crypto_platform, limits = crypto_limits
| sort -agents
| limit 20
```

Scans with records but no summary (the run was cut off, usually by a timeout):

```text
dataSource.name = 'SentinelOne' event.type = 'RemoteOps Scripts' crypto_marker = 's1_crypto_inventory'
| group summaries = count(crypto_record_type == 'summary'), records = count(),
        agent = any(agent.uuid), host = any(crypto_host)
  by scan_id = crypto_scan_id
| filter summaries == 0
| sort -records
| limit 20
```

Summaries with no `agent.uuid` (excluded from every host count):

```text
dataSource.name = 'SentinelOne' event.type = 'RemoteOps Scripts' crypto_marker = 's1_crypto_inventory' crypto_record_type = 'summary' !(agent.uuid = *)
| group summaries = count() by host = crypto_host, platform = crypto_platform
| limit 20
```

Hosts and distinct keys that are quantum-vulnerable:

```text
dataSource.name = 'SentinelOne' event.type = 'RemoteOps Scripts' crypto_marker = 's1_crypto_inventory' crypto_record_type = 'finding'
  crypto_confidence = 'CONFIRMED_ARTIFACT' crypto_quantum_status = 'vulnerable'
  crypto_key_fingerprint != ''
| group hosts = estimate_distinct(agent.uuid), keys = estimate_distinct(crypto_key_fingerprint)
  by algorithm = crypto_algorithm
| sort -keys
| limit 10
```

## Inventory schema (what the fields mean)

| Field | Values and meaning |
|---|---|
| `crypto_marker` | always `s1_crypto_inventory`; filter on it so stdout copies are never counted |
| `crypto_record_type` | `finding` (a key or certificate), `candidate` (configuration or binding), `component` (a crypto library or tool and its version), `summary` (one per scan) |
| `crypto_quantum_status` | `vulnerable` (RSA, DSA, DH, ECC, EdDSA), `hybrid`, `pq` (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, LMS/XMSS, HQC), `unknown` |
| `crypto_assumption` | the hardness assumptions, `+`-joined: `factoring`, `discrete_log`, `elliptic_curve`, `module_lattice`, `ntru_lattice`, `hash_based`, `code_based` |
| `crypto_role` | `signature`, `key_establishment`, `signature_and_key_establishment`, `unknown`; key establishment carries harvest-now-decrypt-later risk |
| `crypto_confidence` | `CONFIRMED_ARTIFACT` means the artifact exists on disk, not that it is in use |
| `crypto_evidence` | for example `X509_CERTIFICATE`, `TLS_SERVICE_BINDING`, `PQ_KEX_CONFIG`, `PQ_KEX_DEFAULT`, `CLASSICAL_KEX_CONFIG`, `STATIC_RSA_KEX_CONFIG`, `OPAQUE_KEYSTORE` |
| `crypto_key_bits`, `crypto_parameter_set`, `crypto_pq_level` | key size (`0` is unknown; PQC keys carry the size in the parameter set, for example `ML-DSA-65`), and the NIST category 1 to 5 |
| `crypto_key_fingerprint` | SHA-256 of the public key, the same across certificates, PEM and SSH keys, so distinct counts are per key |
| `crypto_certificate_expiry`, `crypto_validity_days`, `crypto_is_ca` | certificate expiry, lifetime, and the basic-constraints CA flag |
| `crypto_component`, `crypto_pq_capable` | library or tool and whether its version ships a PQ or hybrid algorithm by default |
| `crypto_scan_id`, `crypto_scan_status`, `crypto_limits` | per scan; `COMPLETE_BOUNDED` covers only the collector's scope |

Plus the RemoteOps context on every record (`task.parentId`, `task.id`, `agent.uuid`,
`endpoint.name`, `site.id`; see `remoteops-to-sdl.md`). The queries above match the PQC dashboard,
which counts hosts by `agent.uuid`. The collector also prints its summary to stdout; that copy is
a console event with the JSON as text, which `crypto_marker` keeps out of every count.

## Detection drafts (optional)

Scheduled PowerQuery rules (`queryType: scheduled`, `queryLang: "2.0"`, 60-minute run and lookback),
created disabled and proven with `detection-testing.md` before they are enabled:

| Rule | Severity | Fires on |
|---|---|---|
| Critically weak RSA key | High | an RSA key at or below 1024 bits outside the OS trust stores |
| Private key export tooling | High | `exportPFX`, `Export-PfxCertificate`, `pkcs12 -export`, mimikatz `crypto::` |
| Static RSA key exchange configured | Medium | TLS allows static RSA key exchange, `STATIC_RSA_KEX_CONFIG` (no forward secrecy); skip `Schannel:` and crypto-policies locations |
| Classical-only key exchange configured | Medium | an explicit classical-only list overrides PQ defaults, `CLASSICAL_KEX_CONFIG` or `CLASSICAL_GROUP_CONFIG`; same skips |
| Crypto configuration tampering | Low | writes to `sshd_config`, `ssh_config`, `openssl.cnf`, `ssl.conf`, `/etc/crypto-policies/` by anything but package and configuration managers |
| Collector run failed | Low | a `summary` record with `crypto_scan_status = 'FAILED'` |

The inventory rules alert once per host per scan until the issue is fixed. Tune the tampering rule's
exclusion list for the fleet before enabling it.

## Migration guidance (for the report)

- NSA CNSA 2.0: ML-KEM-1024 for key establishment and ML-DSA-87 for signatures; hybrid TLS 1.3 key
  exchange during the transition. Flag EdDSA, DSA, finite-field DH and curves below P-384.
- NIST IR 8547 (draft): quantum-vulnerable public-key algorithms are deprecated and then disallowed
  after 2035.
- Prioritise key establishment (harvest now, decrypt later), then long-lived certificates; use
  certificate expiry years as natural replacement points.
- A CycloneDX 1.6 CBOM can be built from an Event Search JSON export of the inventory records that
  includes `agent.uuid`, `site.id`, `task.id` and `endpoint.name`. Treat it as sensitive: it lists
  hosts and paths.

## Validation

- Every runtime panel returns a number or an empty table without an error.
- Each pilot endpoint has exactly one `summary` per scan with an `agent.uuid`; the no-summary and
  unmapped queries return 0 rows.
- On the pilot, a known RSA-2048 certificate shows as `vulnerable`, `factoring`, `crypto_key_bits =
  2048`, and repeated copies of one certificate count as one key.
- A deployed detection draft fires on its positive case and not on its negative one
  (`detection-testing.md`).

## Known constraints

- **The window must cover the scan.** The dashboard opens at 1 hour; inventory tabs stay empty
  unless the window is longer than the time since the last scan.
- **Counts are historical.** Distinct estimates over the window include rotated or retired keys.
  It is not a current-state snapshot.
- **Missing `agent.uuid` hides a host.** Every host count keys on it; run the unmapped query.
- **Never filter without `crypto_marker`.** The marker selects inventory records only, so nothing
  else from the same task is counted.
- **Inventory is not usage.** `CONFIRMED_ARTIFACT` describes what is on disk; use the runtime tab
  for what actually runs.
- **Locations and certificate subjects can be sensitive.** Keep the dashboard private and scoped,
  and never print customer values in shared reports.
