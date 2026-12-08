# Solution: PQC Readiness

Show where quantum-vulnerable cryptography sits in the fleet and how far the move to post-quantum
cryptography (PQC) has gone. RSA, Diffie-Hellman and elliptic-curve keys can be broken by a large
enough quantum computer, and traffic recorded today can be decrypted later, so key establishment is
the first thing to replace.

This is part of the `sdl-solutions` skill. Playbook:
[`sdl-solutions/references/pqc-readiness.md`](../../skills/sdl-solutions/references/pqc-readiness.md).
Delivery mechanics: [RemoteOps results to SDL](remoteops-to-sdl.md).

## Run it with one prompt

- *"Show me our post-quantum exposure"*
- *"Which hosts still load OpenSSL 1.x?"*
- *"Run the crypto inventory on these three endpoints and build the dashboard"*

## Two layers

| Layer | Needs | Shows |
| --- | --- | --- |
| Runtime | EDR telemetry only | Processes loading end-of-life OpenSSL 1.x, private-key export, tools forcing legacy algorithms or protocol versions, key generation by family, rare writers of SSH and OpenSSL configuration |
| Inventory | RemoteOps and a Data Export Profile | Certificates and public keys with algorithm, size, hardness assumption and quantum status; SSH and TLS key-exchange configuration; crypto library versions and whether they ship PQC |

The inventory scripts are read-only Data Collection scripts. They never read private keys or emit
PEM blocks, passwords or command lines.

## What happens

1. **Runtime check.** Read-only queries over 7 days, with every count reported, zeros included.
2. **Dashboard.** The PQC dashboard: Runtime overview, RemoteOps inventory and Migration planning.
3. **Inventory, on your yes.** The Crypto Inventory scripts run on the pilot endpoints you name, one
   per OS, and deliver their results to the Data Lake.
4. **Landing proof.** Every pilot endpoint must have a scan summary with its agent id; scans cut off
   before the summary and summaries with no agent id are listed.
5. **Walk the dashboard.** Exposure, migration progress (scanned, PQ-capable libraries, PQ or hybrid
   key exchange, PQ or hybrid keys) and planning (role, certificate expiry year, long-lived
   certificates, CNSA tier).
6. **Optional detections.** Six scheduled rule drafts (weak RSA keys, private-key export, static RSA
   and classical-only key exchange, configuration tampering, failed scans), created disabled and
   proven with [detection testing](detection-testing.md) before they are enabled.
7. **Report.** Hosts scanned against hosts targeted, the main quantum-vulnerable algorithms and
   roles, and what is still unscanned.

## Read-only mode

The runtime check and reading the dashboard work in read-only mode. Creating the dashboard, running
scripts and creating rules need write enabled ([read-only.md](../read-only.md)).
