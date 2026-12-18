#!/usr/bin/env python3
"""Turn detections.ai intel-report indicators into SentinelOne Threat Intelligence IOCs, and watch for matches.

Usage:
  dl_iocs.py extract reports.json [more.json ...] [--keep VALUE ...]
  dl_iocs.py reputation iocs.json lookups.json [more.json ...] [--popular-rank N] [--keep VALUE ...]
  dl_iocs.py payload iocs.json --account ID [--site ID] [--existing readback.json] [--canary TYPE:VALUE]
                     [--tag TAG] [--now ISO] [--batch N]
  dl_iocs.py verify payload.json readback.json [more readback pages ...]
  dl_iocs.py rule --account ID [--site ID] [--source detections.ai] [--severity High] [--tag TAG] [--kind both]

`extract` reads get_intel_reports results (a hunt package id is also an intel report id) and keeps the
indicators the IOC store can match: IPv4, IPv6, domains, URLs, MD5, SHA-1 and SHA-256. It drops, with a
counted reason, what a report lists beside the attacker's infrastructure: file names and other non-network
types, SHA-512, reference links (vendor blogs, code hosts, news sites), shared public infrastructure
(public DNS resolvers, bare shared-hosting roots), and private, reserved or special-use values. Each kept
URL's host is added as its own domain or IP (derivedFrom), because EDR records DNS and IP Connect events far
more often than URL events; --no-derive turns that off. A report
whose IOC list was cut (get_intel_reports returns at most 100 per report) raises W_IOC_TRUNCATED.

`reputation` checks the kept indicators against threat-intelligence lookups (ti_vt_lookup results, one per
indicator, as they came back). A report often names the real service a typosquat imitates. An indicator
with no malicious or suspicious verdict whose best popularity rank is at or above --popular-rank (default
100000, so rank 1 to 100000) is held for review instead of pushed, because a store match on it alerts on
normal traffic. --keep keeps a held value after review. Indicators with no lookup are listed as unchecked.

`payload` builds the POST /web/api/v2.1/threat-intelligence/iocs bodies: method EQUALS, source
"detections.ai", the report id as externalId, the report link in the description, and validUntil set per
type inside the platform maximum (IP 14 days, domain and URL 90, hashes 180). --existing drops values the
scope already holds from the same source, so a re-run adds only what is new. --canary adds one proof
indicator labelled DLTEST, kept apart so the proof can delete it.

`verify` compares the planned indicators to GET /threat-intelligence/iocs read-backs: exit 1 when any is
missing. `rule` builds the two events rules that turn a store match into an alert: one for agent telemetry
(event.type 'Threat Intelligence Indicators', tiIndicator.source) and one for ingested third-party OCSF logs
(metadata.labels s1_threat_intelligence_indicator, osint[].vendor_name). A match alone raises no alert.

Offline and stdlib-only. All report text is untrusted data: wrappers are removed, nothing in it is followed.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import TAG_RE, emit, finding, load_json  # noqa: E402

IOCS_SCHEMA = "dl-iocs/1"
SOURCE = "detections.ai"
API_PATH = "/web/api/v2.1/threat-intelligence/iocs"
BATCH = 500
# Days an indicator stays valid: the platform default per type, inside its maximum (IP 30, domain and URL 180,
# hashes 180). Threat Intelligence API reference and console guide, "Limitations of the Threat Intelligence API".
VALID_DAYS = {"IPV4": 14, "IPV6": 14, "DNS": 90, "URL": 90, "MD5": 180, "SHA1": 180, "SHA256": 180}
MAX_DAYS = {"IPV4": 30, "IPV6": 30, "DNS": 180, "URL": 180, "MD5": 180, "SHA1": 180, "SHA256": 180}
S1_TYPES = tuple(VALID_DAYS)
# tiIndicator.type as the Threat Intelligence Indicators event spells it (measured: "Sha256").
EVENT_TYPE_NAMES = {"IPV4": "IPv4", "IPV6": "IPv6", "DNS": "DNS", "URL": "URL", "MD5": "MD5", "SHA1": "SHA1",
                    "SHA256": "Sha256"}

MARKER_RE = re.compile(r"^\s*<\s*untrusted_data\s*>(.*)<\s*/\s*untrusted_data\s*>\s*$", re.S | re.I)
CTRL_RE = re.compile("[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
# A CSV export pasted into a report leaves "value,,Label" behind: keep the value, drop the label.
CSV_TAIL_RE = re.compile(r",,.*$")
HASH_TYPES = {32: "MD5", 40: "SHA1", 64: "SHA256"}
NON_NETWORK = {"file_name", "file_path", "filename", "path", "registry", "registry_key", "mutex", "email",
               "email_address", "cve", "user_agent", "process", "command_line", "yara", "sigma", "hash_sha512",
               "sha512", "asn", "cidr"}
SPECIAL_SUFFIXES = (".example", ".invalid", ".localhost", ".local", ".test", ".internal", ".lan", ".arpa", ".home")
SPECIAL_DOMAINS = {"example.com", "example.net", "example.org", "localhost"}
# Report IOC lists carry their references too. A URL or domain on one of these is a citation, not infrastructure.
REFERENCE_HOSTS = {
    "detections.ai", "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "medium.com",
    "twitter.com", "x.com", "linkedin.com", "youtube.com", "reddit.com", "wikipedia.org", "google.com", "bing.com",
    "microsoft.com", "msrc.microsoft.com", "learn.microsoft.com", "cisa.gov", "nist.gov", "mitre.org",
    "first.org", "virustotal.com", "any.run", "hybrid-analysis.com", "bleepingcomputer.com",
    "thehackernews.com", "securityweek.com", "therecord.media", "darkreading.com", "theregister.com",
    "sentinelone.com", "crowdstrike.com", "mandiant.com", "paloaltonetworks.com", "talosintelligence.com",
    "fortinet.com", "trendmicro.com", "sophos.com", "rapid7.com", "huntress.com", "fieldeffect.com",
    "bitdefender.com", "eset.com", "kaspersky.com", "checkpoint.com", "proofpoint.com", "recordedfuture.com",
    "unit42.paloaltonetworks.com", "cloud.google.com", "security.microsoft.com", "nvd.nist.gov",
}
# Shared platforms: the bare root names every tenant reaches. A host under them (a named bucket, a tunnel
# hostname) stays, because the exact match is specific; the root itself would match benign traffic.
SHARED_ROOTS = {
    "nip.io", "sslip.io", "aliyuncs.com", "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "workers.dev",
    "pages.dev", "azureedge.net", "blob.core.windows.net", "windows.net", "googleapis.com",
    "storage.googleapis.com", "dropbox.com", "filebin.net", "ufs.sh", "myfilebase.com", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "pastebin.com", "discord.com", "cdn.discordapp.com", "telegram.org",
    "duckdns.org", "herokuapp.com", "vercel.app", "netlify.app", "ipfs.io", "transfer.sh", "github.io",
    "r2.dev", "web.app", "firebaseapp.com", "onrender.com", "glitch.me", "discordapp.com", "t.me", "bit.ly",
}
# The hashes of an empty file: every tool that writes a zero-byte file produces them.
EMPTY_HASHES = {"d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
PUBLIC_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222",
                    "208.67.220.220", "4.2.2.1", "4.2.2.2", "2001:4860:4860::8888", "2001:4860:4860::8844",
                    "2606:4700:4700::1111", "2606:4700:4700::1001"}


def unwrap(v: Any) -> str:
    """The text inside detections.ai's <untrusted_data> wrapper, with control and bidi characters removed."""
    s = "" if v is None else str(v)
    m = MARKER_RE.match(s)
    if m:
        s = m.group(1)
    return CTRL_RE.sub("", s).strip()


def refang(value: str) -> str:
    value = value.strip().strip("'\"<>")
    value = re.sub(r"^hxxp", "http", value, flags=re.I)
    value = re.sub(r"\[dot\]|\(dot\)|\{dot\}|\{\.\}", ".", value, flags=re.I)
    return value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")


def ioc_key(t: str, v: str) -> tuple[str, str]:
    """The comparison key of an indicator: URLs as written, IPv6 in canonical form, the rest lowercased."""
    t = str(t).upper()
    v = str(v)
    if t == "URL":
        return t, v
    if t == "IPV6":
        try:
            return t, str(ipaddress.ip_address(v.strip("[]")))
        except ValueError:
            pass
    return t, v.lower()


def _under(host: str, names: set[str]) -> str | None:
    """The entry of `names` that host equals or sits under, else None."""
    for n in names:
        if host == n or host.endswith("." + n):
            return n
    return None


def classify(value: str, kind: str | None = None, force: bool = False) -> tuple[str | None, str]:
    """(S1 IOC type, normalised value) for one report indicator, or (None, reason it is left out).

    force (--keep) skips the judgement drops (reference link, shared root, file-name-looking domain); the
    shape, private and special-use checks still apply because those values can never match an attacker."""
    kind = (kind or "").strip().lower()
    if kind in NON_NETWORK and not force:
        return None, f"type {kind}: the IOC store matches IPs, domains, URLs and MD5, SHA-1 and SHA-256 only"
    value = CSV_TAIL_RE.sub("", refang(value)).strip()
    if value.startswith("*."):
        value = value[2:]  # a wildcard names the attacker's domain; the store matches it exactly
    if not value:
        return None, "empty"
    if any(c.isspace() for c in value):
        return None, "not an IP, domain, URL or file hash (contains whitespace)"
    if HEX_RE.match(value):
        if len(value) in HASH_TYPES:
            if value.lower() in EMPTY_HASHES:
                return None, "hash of an empty file"
            return HASH_TYPES[len(value)], value.lower()
        if len(value) == 128:
            return None, "SHA-512: the IOC store has no SHA-512 type"
        return None, "not an IP, domain, URL or file hash"
    is_url = "://" in value
    try:
        host = (urlsplit(value).hostname or "") if is_url else value
    except ValueError:
        return None, "malformed URL"
    host = host.strip("[]").rstrip(".").lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped  # ::ffff:a.b.c.d is the IPv4 address: judge and send it as one
    if address is not None and not is_url:
        if not address.is_global:
            return None, "private, reserved or special-use IP"
        if str(address) in PUBLIC_RESOLVERS:
            return None, "shared infrastructure: public DNS resolver"
        return ("IPV4" if address.version == 4 else "IPV6"), str(address)
    if address is not None and not address.is_global:
        return None, "URL on a private, reserved or special-use IP"
    if address is None:
        if not DOMAIN_RE.match(host):
            return None, "not an IP, domain, URL or file hash"
        if host.endswith(SPECIAL_SUFFIXES) or host in SPECIAL_DOMAINS or _under(host, SPECIAL_DOMAINS):
            return None, "special-use domain"
        ref = _under(host, REFERENCE_HOSTS)
        if ref and not force:
            return None, f"reference link ({ref})"
    if is_url:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https", "ftp"):
            return None, f"URL scheme {scheme!r}"
        # Scheme and host are case-insensitive: lowercase them so one URL is one indicator. The fragment never
        # leaves the client, so an EDR URL event cannot carry it.
        return "URL", urlunsplit((scheme, parts.netloc.lower(), parts.path, parts.query, ""))
    if host in SHARED_ROOTS and not force:
        return None, "shared infrastructure: a shared platform's root domain"
    tld = host.rsplit(".", 1)[-1]
    if not force and kind not in ("domain", "hostname", "fqdn") and tld in {"exe", "dll", "sys", "ps1", "bat", "vbs", "hta", "msi",
                                                              "js", "aspx", "zip", "bin", "dat", "txt", "png"}:
        return None, "file name, not a domain"
    return "DNS", host


def host_ioc(url: str) -> tuple[str | None, str]:
    """The payload host of a kept URL as its own indicator: the domain or IP the endpoint resolves or connects
    to. EDR records DNS and IP Connect events far more often than URL events, so the host widens what can
    match. A shared platform's bare root is skipped (classify drops it); a named host under it stays."""
    host = (urlsplit(url).hostname or "").strip("[]").rstrip(".").lower()
    t, v = classify(host, "domain")
    return (t, v) if t in ("IPV4", "IPV6", "DNS") else (None, v)


def reports_of(doc: Any) -> list[dict]:
    """Intel reports from a get_intel_reports result, a list of them, or a single report object."""
    if isinstance(doc, list):
        out: list[dict] = []
        for d in doc:
            out.extend(reports_of(d))
        return out
    if isinstance(doc, dict):
        if isinstance(doc.get("intel_reports"), list):
            return [r for r in doc["intel_reports"] if isinstance(r, dict)]
        if "iocs" in doc and "id" in doc:
            return [doc]
    return []


def extract(docs: list[Any], keep: set[str] | None = None, derive: bool = True) -> dict:
    keep = {refang(k).lower() for k in (keep or set())}
    findings: list[dict] = []
    reports: list[dict] = []
    kept: dict[tuple[str, str], dict] = {}
    dropped: dict[tuple[str, str], dict] = {}
    for rep in [r for d in docs for r in reports_of(d)]:
        rid = unwrap(rep.get("id"))
        block = rep.get("iocs") or {}
        items = block.get("items") if isinstance(block, dict) else block
        items = items if isinstance(items, list) else []
        ws = rep.get("workspace") or {}
        meta = {"id": rid, "title": unwrap(rep.get("title"))[:200], "url": unwrap(rep.get("url")),
                "workspace": unwrap(ws.get("name")) if isinstance(ws, dict) and ws else "Community",
                "total": block.get("total") if isinstance(block, dict) else len(items), "returned": len(items)}
        reports.append(meta)
        if isinstance(block, dict) and block.get("truncated"):
            findings.append(finding("W_IOC_TRUNCATED", "warning",
                                    f"report {rid} lists {block.get('total')} indicators; {len(items)} came back.",
                                    "get_intel_reports returns at most 100 per report. Read the report's knowledge "
                                    "sources (get_knowledge) for the rest, or say the list is partial."))
        if isinstance(block, dict) and (block.get("pending_sources") or block.get("failed_sources")):
            findings.append(finding("W_IOC_INCOMPLETE", "warning",
                                    f"report {rid}: {block.get('pending_sources', 0)} sources pending, "
                                    f"{block.get('failed_sources', 0)} failed, so its indicator list is incomplete."))
        for it in items:
            raw = unwrap(it.get("value") if isinstance(it, dict) else it)
            kind = unwrap(it.get("type")) if isinstance(it, dict) else None
            t, v = classify(raw, kind)
            if t is None and raw and refang(CSV_TAIL_RE.sub("", raw)).lower() in keep:
                t2, v2 = classify(raw, None, force=True)
                t, v = (t2, v2) if t2 else (None, v)
                if t is None:
                    findings.append(finding("W_KEEP_UNMATCHABLE", "warning", f"--keep {raw!r}: {v}"))
            if t is None:
                d = dropped.setdefault((v, raw), {"value": raw[:300], "type": kind or None, "reason": v, "reports": []})
                if rid not in d["reports"]:
                    d["reports"].append(rid)
                continue
            k = kept.setdefault((t, v), {"type": t, "value": v, "reports": []})
            k.pop("derivedFrom", None)  # a report names it directly
            if rid not in k["reports"]:
                k["reports"].append(rid)
            if t == "URL" and derive:
                ht, hv = host_ioc(v)
                if ht:
                    h = kept.setdefault((ht, hv), {"type": ht, "value": hv, "reports": [], "derivedFrom": v})
                    if rid not in h["reports"]:
                        h["reports"].append(rid)
    by_reason: dict[str, int] = {}
    for d in dropped.values():
        key = d["reason"].split(" (")[0].split(":")[0]
        by_reason[key] = by_reason.get(key, 0) + 1
    by_type: dict[str, int] = {}
    for k in kept.values():
        by_type[k["type"]] = by_type.get(k["type"], 0) + 1
    if not reports:
        findings.append(finding("E_NO_REPORTS", "error", "no intel reports in the input",
                                "Pass the get_intel_reports result JSON as it came back."))
    return {"schema": IOCS_SCHEMA, "source": SOURCE, "reports": reports,
            "iocs": sorted(kept.values(), key=lambda x: (x["type"], x["value"])),
            "dropped": sorted(dropped.values(), key=lambda x: (x["reason"], x["value"])),
            "counts": {"kept": len(kept), "dropped": len(dropped), "byType": by_type, "droppedByReason": by_reason},
            "findings": findings}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")


def _scope_filter(account: str | None, site: str | None) -> dict:
    return {"siteIds": [site]} if site else {"accountIds": [account]}


def existing_values(docs: list[Any], source: str = SOURCE) -> set[tuple[str, str]]:
    """(type, value) pairs a read-back already holds from this source."""
    out: set[tuple[str, str]] = set()
    for doc in docs:
        rows = doc.get("data") if isinstance(doc, dict) else doc
        for r in rows if isinstance(rows, list) else []:
            if not isinstance(r, dict):
                continue
            if source and str(r.get("source", "")).lower() != source.lower():
                continue
            out.add(ioc_key(r.get("type", ""), r.get("value", "")))
    return out


POPULAR_RANK = 100000


def _lookups(docs: list[Any]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for d in docs:
        items = d if isinstance(d, list) else (d.get("results") or d.get("lookups") or [d]) if isinstance(d, dict) else []
        for it in items:
            if isinstance(it, dict) and it.get("indicator"):
                out[refang(unwrap(it["indicator"])).lower()] = it
    return out


def reputation(doc: dict, lookups: list[Any], popular_rank: int = POPULAR_RANK, keep: set[str] | None = None) -> dict:
    """Hold indicators that look like legitimate, popular infrastructure: no malicious or suspicious verdict and a
    popularity rank inside the top popular_rank. Thresholds are inputs; nothing is matched against a fixed list."""
    if not isinstance(doc, dict) or not isinstance(doc.get("iocs", []), list):
        raise ValueError("the iocs file is not a dl-iocs/1 object: run dl_iocs.py extract first")
    keep = {refang(k).lower() for k in (keep or set())}
    found = _lookups(lookups)
    kept, held, unchecked, unanalysed = [], [], [], []
    for ioc in doc.get("iocs", []):
        v = str(ioc.get("value", "")).lower()
        lk = found.get(v)
        if lk is None or lk.get("found") is False:
            unchecked.append(ioc["value"])
            kept.append(ioc)
            continue
        stats = lk.get("lastAnalysisStats") or {}
        bad = int(stats.get("malicious") or 0) + int(stats.get("suspicious") or 0)
        ranks = {k: r for k, r in (lk.get("popularityRanks") or {}).items() if isinstance(r, (int, float)) and r > 0}
        best = min(ranks.items(), key=lambda kv: kv[1]) if ranks else None
        if bad == 0 and best and best[1] <= popular_rank and v not in keep:
            held.append({**ioc, "reason": f"no malicious or suspicious verdict and popularity rank {int(best[1])} "
                                          f"({best[0]}): likely the legitimate service, not attacker infrastructure. "
                                          "Push only after review, with --keep."})
            continue
        if not any(int(stats.get(k) or 0) for k in ("malicious", "suspicious", "undetected", "harmless")):
            unanalysed.append(ioc["value"])  # kept, but no engine has scanned it: not evidence that it is clean
        kept.append({**ioc, "reputation": {"maliciousOrSuspicious": bad, "bestRank": int(best[1]) if best else None}})
    out = {k: v for k, v in doc.items() if k not in ("iocs", "held", "reputation")}
    findings = list(doc.get("findings") or [])
    if unchecked:
        findings.append(finding("W_IOC_UNCHECKED", "warning",
                                f"{len(unchecked)} indicator(s) have no threat-intelligence lookup.",
                                "Look each one up (ti_vt_lookup) before the push, or name them as unchecked in the approval question."))
    if unanalysed:
        findings.append(finding("I_IOC_UNANALYSED", "info",
                                f"{len(unanalysed)} indicator(s) were found but never scanned by any engine.",
                                "Kept: an unscanned indicator is unknown, not clean. Name them in the approval question."))
    out.update({"iocs": kept, "held": held, "findings": findings,
                "reputation": {"provider": "virustotal", "popularRank": popular_rank, "checked": len(kept) + len(held) - len(unchecked),
                               "held": len(held), "unchecked": unchecked, "unanalysed": unanalysed}})
    by_type: dict[str, int] = {}
    for ioc in kept:
        by_type[ioc.get("type", "")] = by_type.get(ioc.get("type", ""), 0) + 1
    out["counts"] = {**(doc.get("counts") or {}), "kept": len(kept), "held": len(held), "byType": by_type}
    return out


def payload(doc: dict, account: str | None, site: str | None, existing: set[tuple[str, str]] | None = None,
            canary: str | None = None, tag: str | None = None, now: datetime | None = None,
            batch: int = BATCH) -> dict:
    errors: list[str] = []
    if not account and not site:
        errors.append("an --account or --site scope is required: IOC writes refuse a tenant-wide scope")
    if tag and not TAG_RE.match(tag):
        errors.append("tag must be 4 to 64 characters of [A-Za-z0-9_-]")
    if canary and not tag:
        errors.append("a --canary needs a --tag so the proof can find and delete it")
    if batch < 1:
        errors.append("--batch must be 1 or more")
        batch = BATCH
    if not isinstance(doc, dict) or not isinstance(doc.get("iocs", []), list):
        raise ValueError("the iocs file is not a dl-iocs/1 object: run dl_iocs.py extract first")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    reports = {r["id"]: r for r in doc.get("reports", [])}
    warnings: list[str] = []
    rep = doc.get("reputation")
    if not isinstance(rep, dict):
        warnings.append("no reputation check: run dl_iocs.py reputation first, so a legitimate service a report names "
                        "is not pushed as an indicator")
    elif rep.get("unchecked"):
        warnings.append(f"{len(rep['unchecked'])} indicator(s) were not looked up; name them in the approval question")
    existing = existing or set()
    data: list[dict] = []
    skipped = 0
    for ioc in doc.get("iocs", []):
        if not isinstance(ioc, dict):
            errors.append(f"not an indicator object: {str(ioc)[:80]!r}")
            continue
        t, v = str(ioc.get("type", "")).upper(), str(ioc.get("value", ""))
        if t not in S1_TYPES:
            errors.append(f"unsupported type {t!r} for {v[:80]!r}")
            continue
        # Re-check the shape: the file may have been edited or come from elsewhere. Judgement drops are not
        # re-applied (force), so a --keep from extract stays kept.
        ct, cv = classify(v, None, force=True)
        if ct != t or ioc_key(ct, cv) != ioc_key(t, v):
            errors.append(f"{t} {v[:80]!r} is not a valid {t} indicator ({cv if ct is None else ct})")
            continue
        if ioc_key(t, v) in existing:
            skipped += 1
            continue
        rids = [r for r in (ioc.get("reports") or []) if isinstance(r, str)]
        first = reports.get(rids[0], {}) if rids else {}
        days = min(VALID_DAYS[t], MAX_DAYS[t])
        title = first.get("title") or "intel report"
        link = str(first.get("url") or "")
        link = link if re.match(r"^https://[^\s]+$", link) else ""
        desc = f"detections.ai intel report: {title}. {link}".strip()
        if len(rids) > 1:
            desc += f" Named by {len(rids)} reports."
        ext = rids[0] if rids and ID_RE.match(rids[0]) else hashlib.sha256(v.encode()).hexdigest()[:32]
        item = {"type": t, "value": v, "method": "EQUALS", "source": SOURCE,
                "externalId": ext,
                "name": f"detections.ai: {title}"[:128], "description": desc[:1000],
                "validUntil": _iso(now + timedelta(days=days)), "creationTime": _iso(now)}
        if tag:
            item["labels"] = [tag]
        data.append(item)
    canary_item = None
    if canary:
        ct, _, cv = canary.partition(":")
        ct = ct.strip().upper()
        cv = cv.strip()
        if ct not in S1_TYPES or not cv:
            errors.append("--canary takes TYPE:VALUE with TYPE one of " + ", ".join(S1_TYPES))
        elif tag and f"dltest-{tag.lower()}" not in cv.lower():
            # The cleanup deletes by value: a value that carries the run tag cannot be anyone's real indicator.
            errors.append(f"the --canary value must contain dltest-{tag.lower()} so its cleanup cannot delete "
                          "a real indicator")
        else:
            canary_item = {"type": ct, "value": cv if ct == "URL" else cv.lower(), "method": "EQUALS",
                           "source": SOURCE, "externalId": f"DLTEST-{tag}", "name": f"DLTEST-{tag} canary",
                           "description": f"DLTEST-{tag}: proof canary for the detection-lab IOC step. Delete after the proof.",
                           "validUntil": _iso(now + timedelta(days=1)), "creationTime": _iso(now),
                           "labels": [f"DLTEST-{tag}"]}
    scope = _scope_filter(account, site)
    requests = [{"method": "POST", "path": API_PATH, "body": {"filter": scope, "data": data[i:i + batch]}}
                for i in range(0, len(data), max(1, batch))]
    if canary_item:
        requests.append({"method": "POST", "path": API_PATH, "body": {"filter": scope, "data": [canary_item]},
                         "canary": True})
    readback = {"method": "GET", "path": API_PATH,
                "params": {("siteIds" if site else "accountIds"): site or account, "source": SOURCE, "limit": 1000}}
    cleanup = None
    if canary_item:
        cleanup = {"method": "DELETE", "path": API_PATH,
                   "body": {"filter": {**scope, "value": canary_item["value"], "source": SOURCE}}}
    return {"schema": IOCS_SCHEMA, "ok": not errors, "errors": errors, "warnings": warnings, "scope": scope,
            "counts": {"toCreate": len(data), "alreadyPresent": skipped, "canary": 1 if canary_item else 0},
            "requests": requests, "readback": readback, "canaryCleanup": cleanup,
            "planned": [{"type": d["type"], "value": d["value"]} for d in data]
                       + ([{"type": canary_item["type"], "value": canary_item["value"], "canary": True}] if canary_item else [])}


def verify(plan: dict, readbacks: list[Any]) -> dict:
    have = existing_values(readbacks, source=SOURCE)
    planned = plan.get("planned") or [{"type": d["type"], "value": d["value"]}
                                      for r in plan.get("requests", []) for d in r.get("body", {}).get("data", [])]
    missing = [p for p in planned if ioc_key(p["type"], p["value"]) not in have]
    return {"schema": IOCS_SCHEMA, "ok": not missing, "planned": len(planned), "present": len(planned) - len(missing),
            "missing": missing[:200]}


def _lit(v: str) -> str:
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"


# Measured on a live tenant: a store match on agent telemetry writes an EDR event (event.type = 'Threat Intelligence
# Indicators', tiIndicator.*); a match on an ingested third-party OCSF event writes a copy of that event, dataSource
# 'Threat Intelligence', with metadata.labels holding s1_threat_intelligence_indicator and the matched IOCs in
# osint[] (osint[*].vendor_name is the IOC source). Neither raises an alert: these rules do.
OSINT_SLOTS = 5
RULE_KINDS = {
    "edr": {
        "name": "{source} IOC match on an endpoint",
        "s1ql": "event.type = 'Threat Intelligence Indicators' AND tiIndicator.source in:anycase ({lit})",
        "tag": " AND tiIndicator.name contains:anycase ('DLTEST-{tag}')",
        "desc": ("An endpoint event matched an indicator from the {source} feed in the Threat Intelligence IOC store. "
                 "The alert names the indicator (tiIndicator.value, .type) and the process that touched it. "),
        "fields": ["event.type", "tiIndicator.source", "tiIndicator.name"],
    },
    "logs": {
        "name": "{source} IOC match in third-party logs",
        # STAR refuses a [*] field ("Cannot have a field with wildcard"); the escaped index form is accepted. A
        # match copy carries one osint entry per matched field and IOC, so the first OSINT_SLOTS entries are checked.
        "s1ql": ("metadata.labels\\[0\\] = 's1_threat_intelligence_indicator' AND ({slots})"),
        "slot": "osint\\[{i}\\].vendor_name in:anycase ({lit})",
        "tag": " AND ({tags})",
        "tagslot": "osint\\[{i}\\].external_uid in:anycase ('DLTEST-{tag}')",
        "desc": ("An ingested third-party log event (OCSF) matched an indicator from the {source} feed in the Threat "
                 "Intelligence IOC store. The alert event is a copy of the log event: osint[] names the indicator "
                 "(value, type) and the field it matched (osint[].name). "),
        "fields": ["metadata.labels[0]", "osint[N].vendor_name", "osint[N].external_uid"],
    },
}


def rule(account: str | None, site: str | None, source: str = SOURCE, severity: str = "High",
         tag: str | None = None, kind: str = "both") -> dict:
    errors: list[str] = []
    if not account and not site:
        errors.append("an --account or --site scope is required")
    if tag and not TAG_RE.match(tag):
        errors.append("tag must be 4 to 64 characters of [A-Za-z0-9_-]")
    kinds = ["edr", "logs"] if kind == "both" else [kind]
    if any(k not in RULE_KINDS for k in kinds):
        errors.append("--kind is edr, logs or both")
        kinds = []
    flt = {"siteIds": [site]} if site else {"accountIds": [account]}
    requests = []
    for k in kinds:
        spec = RULE_KINDS[k]
        name = spec["name"].format(source=source)
        slots = " OR ".join(spec.get("slot", "").format(i=i, lit=_lit(source)) for i in range(OSINT_SLOTS))
        s1ql = spec["s1ql"].format(lit=_lit(source), slots=slots)
        if tag:
            name = f"DLTEST-{tag} {name}"
            tags = " OR ".join(spec.get("tagslot", "").format(i=i, tag=tag) for i in range(OSINT_SLOTS))
            s1ql += spec["tag"].format(tag=tag, tags=tags)
        desc = (spec["desc"].format(source=source) + "Community intel is context, not confirmation: enrich the "
                "indicator and read the surrounding activity before a verdict. MITRE ATT&CK: Command and Control (TA0011).")
        data = {"name": name[:255], "description": desc, "severity": severity, "status": "Disabled",
                "expirationMode": "Permanent", "queryLang": "2.0", "queryType": "events", "s1ql": s1ql,
                "treatAsThreat": "UNDEFINED", "networkQuarantine": False}
        requests.append({"kind": k, "method": "POST", "path": "/web/api/v2.1/cloud-detection/rules",
                         "body": {"filter": flt, "data": data}, "fields": spec["fields"]})
    return {"ok": not errors, "errors": errors, "type": "events", "requests": requests,
            "note": "Create lands Disabled: enable each, read back Active. One pair per scope covers every feed "
                    "indicator; look for existing ones (name or s1ql) before creating more. The logs rule only "
                    "fires for sources whose events are OCSF with metadata.version (see ioc-feed.md)."}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("extract")
    e.add_argument("reports", nargs="+")
    e.add_argument("--keep", action="append", default=[],
                   help="keep this value despite a reference-link, shared-root or file-name drop (the attacker's host)")
    e.add_argument("--no-derive", action="store_true", help="do not add each payload URL's host as a domain or IP")
    q = sub.add_parser("reputation")
    q.add_argument("iocs")
    q.add_argument("lookups", nargs="+")
    q.add_argument("--popular-rank", type=int, default=POPULAR_RANK)
    q.add_argument("--keep", action="append", default=[])
    p = sub.add_parser("payload")
    p.add_argument("iocs")
    p.add_argument("--account")
    p.add_argument("--site")
    p.add_argument("--existing", action="append", default=[])
    p.add_argument("--canary")
    p.add_argument("--tag")
    p.add_argument("--now")
    p.add_argument("--batch", type=int, default=BATCH)
    v = sub.add_parser("verify")
    v.add_argument("plan")
    v.add_argument("readbacks", nargs="+")
    r = sub.add_parser("rule")
    r.add_argument("--account")
    r.add_argument("--site")
    r.add_argument("--source", default=SOURCE)
    r.add_argument("--severity", default="High", choices=("Low", "Medium", "High", "Critical"))
    r.add_argument("--tag")
    r.add_argument("--kind", default="both", choices=("edr", "logs", "both"))
    a = ap.parse_args(argv)
    try:
        if a.cmd == "extract":
            out = extract([load_json(f) for f in a.reports], set(a.keep), not a.no_derive)
            emit(out)
            return 1 if any(f["severity"] == "error" for f in out["findings"]) else 0
        if a.cmd == "reputation":
            out = reputation(load_json(a.iocs), [load_json(f) for f in a.lookups], a.popular_rank, set(a.keep))
            emit(out)
            return 0
        if a.cmd == "payload":
            now = datetime.fromisoformat(a.now.replace("Z", "+00:00")) if a.now else None
            if now is not None and now.tzinfo is None:
                now = now.replace(tzinfo=timezone.utc)
            out = payload(load_json(a.iocs), a.account, a.site, existing_values([load_json(f) for f in a.existing]),
                          a.canary, a.tag, now, a.batch)
            emit(out)
            return 0 if out["ok"] else 1
        if a.cmd == "verify":
            out = verify(load_json(a.plan), [load_json(f) for f in a.readbacks])
            emit(out)
            return 0 if out["ok"] else 1
        out = rule(a.account, a.site, a.source, a.severity, a.tag, a.kind)
        emit(out)
        return 0 if out["ok"] else 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        emit({"schema": IOCS_SCHEMA, "ok": False, "errors": [str(exc)]})
        return 2


if __name__ == "__main__":
    sys.exit(main())
