#!/usr/bin/env python3
"""Generate the synthetic proof events for a detection spec, with negative twins.

Usage: dl_seed.py spec.json --tag TAG [--now-ns N] [--assets endpoints.json] [--agents agents.json] [--account ID]
                  [--site ID] [--asset-offset N] [--allow-token T] [--allow-unknown]

spec.test shape:
  {"dataSource": "DetectionLab Golden",
   "positives": [{"label": "...", "events": [{<fields>, "_offsetSeconds": -60}, ...]}],
   "negatives": [{"label": "benign twin", "why": "...", "events": [...]}],
   "bindDevice": true,                       # optional; false skips device.uid binding
   "enrichment": {"lookupTable", "ipField", "dataSourceName"}}   # optional, parser route only

String values may use {principal}, {host}, {ip}, {tag} and {case_id}; each case gets its
own principal (dl-<tag>-p<n>@example.com), host and documentation-range IP because streaks and cool-off dedupe
identical rows and a shared principal would let one case mask another. {case_id} is a random id made once per
case: every event of the case shares it, and no two cases (or runs) do.

--assets takes an endpoint table ({"columnNames": [...], "rows": [[...]]} or a list of objects) with
device_agentid, device_host, device_assetid, device_agentuuid, device_ip and optional device_lastuser and
device_serial. Every case, positives first, gets its own endpoint, and {host}, {ip}, {agent_uuid}, {agent_id},
{asset_id}, {user} and {serial} take that endpoint's values. endpoint.name and agent.uuid in an event are set to
the endpoint's. Real-time rules (events, correlation, uebafirstseen) also get device.uid (the agent id) and
class_uid 1007 on every event that does not set device.uid itself, unless test.bindDevice is false.

An event marked "_phase": "baseline" is history the rule must already know
(First Seen): it is emitted separately and ingested BEFORE the rule is enabled.

An event marked "_route": "parser" goes to HEC raw through the enrichment parser built from
assets/enrich-parser.hjson, which looks the endpoint up by IP and sets device.uid and class_uid. It is kept out
of logContent and batches and emitted in parserContent instead.

Output: {"tag", "events": [...], "hec": {"endpoint": "event", "logContent": ...},
         "baseline": {"events": [...], "logContent": ..., ["parserContent"]},
         "batches": [logContent, ...],   # live events grouped by event time, oldest first: send them in order,
                                         # a few seconds apart, so sequence order is visible to the platform
         "phases": {"negatives": {"events", "logContent", "batches", ["parserContent"]}, "positives": {...}},
                                         # staged proof: negatives first, a quiet period, then positives
         "expect": {"positivePrincipals": [...], "negativePrincipals": [...], "ruleType": "...", "positiveCases": n,
                    "caseIds": {"<dl_case>": [principal, host, ip, ...]}},       # the score ties each alert to its case
         "caseAssets": {"<dl_case>": {"name", "agentId", "assetId", "agentUuid", "principal"}},   # with --assets
         "assetSelection": {"offset": n, "tableSize": n, "eligible": n, "cases": n, "skippedNotInAgents": n,
                            ["skippedOtherAccount": n], ["skippedOtherSite": n]},   # with --assets (--agents, --asset-offset)
         "site": "<site id>",                       # with --site: every event carries site.id
         "expectDevice": bool,
         "enrichParser": {"path", "name", "content"},                              # parser route only
         "checks": [...], "guard": [...], "errors": [...], "ok": bool}

Two offline gates run before anything reaches a tenant:
  guard   every IP is in a documentation or private range, every domain is
          .example/.test/.invalid or example.com/net/org, and nothing looks
          like a key or token;
  checks  every positive event that should match satisfies the rule's filter
          and no negative event does, using a small evaluator for the filter
          subset (=, ==, !=, <, >, contains, in, starts_with, ends_with, matches (each with :anycase|:matchcase), =*,
          AND/OR/NOT/!, parentheses). Anything outside the subset is UNKNOWN,
          never a pass. The group-key check (check K_group_keys, query "group keys") asks that every
          live event of a positive case carries the same value for each field the rule groups or joins on.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import FIELD_RE, RUN_FIELD, check_tag, emit, load_json, spec_queries, split_initial, strip_strings  # noqa: E402

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PARSER_TEMPLATE = os.path.join(SKILL, "assets", "enrich-parser.hjson")
REALTIME = ("events", "correlation", "uebafirstseen")

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "2001:db8::/32")]
SAFE_DOMAIN = re.compile(r"(?:^|\.)(?:example\.(?:com|net|org)|[a-z0-9-]+\.(?:example|test|invalid))$", re.I)
SECRETISH = re.compile(r"sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{20,}\.")


# ---------------------------------------------------------------- evaluator
class Unsupported(Exception):
    pass


TOK = re.compile(r"\s*(?:(\|\|)|(\()|(\))|('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")|(==|!=|<=|>=|=|<|>)|(!)|(,)|(\*)|(-?\d+(?:\.\d+)?)|([A-Za-z_][\w.:\[\]*]*))")


ESCAPE_RE = re.compile(r"\\(.)", re.S)


def unescape(body: str) -> str:
    """A string literal as the platform reads it (measured 2026-12-09, real-time rules and PowerQuery alike): a backslash
    escapes the next character and is dropped, so \\\\ is one backslash, \\' is a quote, and a single backslash before any
    other character vanishes (\\s reads as s, \\d as d)."""
    return ESCAPE_RE.sub(lambda m: m.group(1), body)


def tokenize(s: str, raw_literals: bool = False) -> list[tuple[str, str]]:
    """String literals are unescaped as the platform reads them (unescape), for every rule type. raw_literals keeps a
    literal exactly as written; the rule checks do not use it."""
    out, i = [], 0
    while i < len(s):
        if s[i].isspace():
            i += 1
            continue
        m = TOK.match(s, i)
        if not m or m.end() == i:
            raise Unsupported(f"cannot read the filter at: {s[i:i + 20]!r}")
        kinds = ("oror", "lp", "rp", "str", "op", "bang", "comma", "star", "num", "word")
        for k, g in zip(kinds, m.groups()):
            if g is not None:
                if k == "oror":
                    k, g = "word", "or"
                elif k == "str":
                    g = g[1:-1] if raw_literals else unescape(g[1:-1])
                out.append((k, g))
                break
        i = m.end()
    return out


class Parser:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self, k=None, v=None):
        if self.i >= len(self.t):
            return None
        tk = self.t[self.i]
        if k and tk[0] != k:
            return None
        if v and tk[1].lower() != v:
            return None
        return tk

    def take(self):
        tk = self.t[self.i]
        self.i += 1
        return tk

    def parse(self):
        node = self.or_()
        if self.i != len(self.t):
            raise Unsupported(f"unexpected token {self.t[self.i][1]!r}")
        return node

    def or_(self):
        n = self.and_()
        while self.peek("word", "or"):
            self.take()
            n = ("or", n, self.and_())
        return n

    def and_(self):
        n = self.not_()
        while True:
            if self.peek("word", "and"):
                self.take()
                n = ("and", n, self.not_())
            elif self.peek("lp") or self.peek("bang") or self.peek("word", "not") or (self.peek("word") and not self.peek("word", "or")):
                n = ("and", n, self.not_())  # implicit AND between terms
            else:
                return n

    def not_(self):
        if self.peek("bang") or self.peek("word", "not"):
            self.take()
            if not self.peek("lp"):
                # measured by the powerquery skill: !x contains / NOT x = / NOT x in without parentheses return 0 rows
                raise Unsupported("unparenthesised negation: write !(...)")
            return ("not", self.not_())
        return self.atom()

    def atom(self):
        if self.peek("lp"):
            self.take()
            n = self.or_()
            if not self.peek("rp"):
                raise Unsupported("missing )")
            self.take()
            return n
        tk = self.peek("word")
        if not tk:
            raise Unsupported(f"expected a field, got {self.t[self.i][1] if self.i < len(self.t) else 'end'!r}")
        field = self.take()[1]
        if self.peek("op"):
            op = self.take()[1]
            if self.peek("star"):
                self.take()
                if op in ("=", "=="):
                    return ("present", field)
                raise Unsupported("only field = * is supported with *")
            return ("cmp", field, op, self.value())
        w = self.peek("word")
        if w and w[1] in ("ContainsCIS", "In", "RegExp") or (w and w[1].lower() in ("containscis", "regexp")):
            raise Unsupported(f"{w[1]!r} is a queryLang 1.0 operator: it matches nothing in a 2.0 body")
        if w and w[1].lower() in ("contains", "contains:anycase", "contains:matchcase"):
            mode = self.take()[1].lower()
            if self.peek("lp"):
                return ("contains", field, mode, self.list_())
            return ("contains", field, mode, [self.value()])
        if w and w[1].lower() in ("starts_with", "ends_with", "matches", "starts_with:anycase", "ends_with:anycase", "matches:anycase",
                                  "starts_with:matchcase", "ends_with:matchcase", "matches:matchcase"):
            op = self.take()[1].lower()
            return ("affix", field, op, self.list_() if self.peek("lp") else [self.value()])
        if w and w[1].lower() in ("in", "in:anycase", "in:matchcase"):
            mode = self.take()[1].lower()
            return ("in", field, self.list_(), mode == "in:anycase")
        raise Unsupported(f"unsupported operator after {field!r}")

    def value(self):
        if self.peek("str") or self.peek("num"):
            return self.take()[1]
        if self.peek("word", "true") or self.peek("word", "false"):
            return self.take()[1].lower()
        raise Unsupported("expected a literal value")

    def list_(self):
        if not self.peek("lp"):
            raise Unsupported("expected (")
        self.take()
        vals = [self.value()]
        while self.peek("comma"):
            self.take()
            vals.append(self.value())
        if not self.peek("rp"):
            raise Unsupported("expected )")
        self.take()
        return vals


NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
# POSIX bracket classes, which both platform engines read inside a bracket expression ([[:space:]] matched, measured
# 2026-12-09), as Python character-set contents
POSIX_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z",
                 "space": r" \t\n\r\f\v", "blank": r" \t", "xdigit": "0-9A-Fa-f", "word": r"\w",
                 "punct": re.escape("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"), "cntrl": r"\x00-\x1f\x7f",
                 "print": r"\x20-\x7e", "graph": r"\x21-\x7e"}
POSIX_RE = re.compile(r"\[:([A-Za-z]+):\]")


def posix_to_python(pattern: str) -> str:
    """Translate POSIX bracket classes ([:space:] inside [...]) for Python's re. An unknown class name cannot be
    evaluated offline: Unsupported, so the check is unknown, never a guess."""
    def sub(m):
        name = m.group(1).lower()
        if name not in POSIX_CLASSES:
            raise Unsupported(f"POSIX class [:{m.group(1)}:] the offline evaluator does not model")
        return POSIX_CLASSES[name]
    return POSIX_RE.sub(sub, pattern)


def _num(x):
    s = str(x).strip()
    return float(s) if NUM_RE.match(s) else None


def evaluate(node, ev: dict):
    """True / False / None (unknown)."""
    k = node[0]
    if k in ("and", "or"):
        a, b = evaluate(node[1], ev), evaluate(node[2], ev)
        if k == "and":
            return False if (a is False or b is False) else (None if (a is None or b is None) else True)
        return True if (a is True or b is True) else (None if (a is None or b is None) else False)
    if k == "not":
        v = evaluate(node[1], ev)
        return None if v is None else not v
    field = node[1]
    present = field in ev and ev[field] not in (None, "")
    if k == "present":
        return present
    val = ev.get(field)
    if k == "cmp":
        op, lit = node[2], node[3]
        if not present:
            return op == "!="  # measured: tag != 'logVolume' keeps rows that have no tag
        if op in ("<", ">", "<=", ">="):
            a, b = _num(val), _num(lit)
            if a is None or b is None:
                return None
            return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]
        eq = str(val) == str(lit) or (_num(val) is not None and _num(val) == _num(lit))
        if isinstance(val, bool):
            eq = str(val).lower() == str(lit).lower()
        # string = is case-sensitive (the powerquery skill: event.type = 'process creation' returns nothing)
        return eq if op in ("=", "==") else not eq
    if k == "contains":
        if not present:
            return False
        mode, lits = node[2], node[3]
        s = str(val)
        if mode.endswith("matchcase"):
            return any(str(x) in s for x in lits)
        return any(str(x).lower() in s.lower() for x in lits)  # bare contains is case-insensitive (measured)
    if k == "affix":
        if not present:
            return False
        op, lits = node[2], node[3]
        case = op.endswith(":matchcase")  # starts_with, ends_with and matches are case-insensitive by default (powerquery skill)
        s = str(val) if case else str(val).lower()
        if op.startswith("matches"):
            try:
                return any(re.search(posix_to_python(str(x)), str(val), 0 if case else re.I) for x in lits)  # unanchored, like contains
            except re.error as e:
                raise Unsupported(f"regex the offline evaluator cannot read: {e}") from None
        vals = [str(x) if case else str(x).lower() for x in lits]
        return any(s.startswith(x) for x in vals) if op.startswith("starts_with") else any(s.endswith(x) for x in vals)
    if k == "in":
        if not present:
            return False
        fold = (lambda x: str(x).lower()) if node[3] else str
        return any(fold(val) == fold(x) or (_num(val) is not None and _num(val) == _num(x)) for x in node[2])
    raise Unsupported(k)


def initial_filter(q: str) -> str:
    """The part of a query before the first pipe outside quotes."""
    return split_initial(q)[0]


def matches(q: str, ev: dict, raw_literals: bool = False):
    f = initial_filter(q)
    if not f:
        return True, "empty initial filter"
    try:
        return evaluate(Parser(tokenize(f, raw_literals)).parse(), ev), "initial filter"
    except Unsupported as e:
        return None, f"unsupported: {e}"


# ---------------------------------------------------------------- seeding
def _fill(v, subs):
    if isinstance(v, str):
        for k, s in subs.items():
            v = v.replace("{" + k + "}", s)
        return v
    if isinstance(v, list):
        return [_fill(x, subs) for x in v]
    if isinstance(v, dict):
        return {k: _fill(x, subs) for k, x in v.items()}
    return v


FILE_EXT = re.compile(r"\.(exe|dll|sys|ps1|psm1|bat|cmd|sh|txt|log|json|xml|csv|tmp|lnk|vbs|js|hta|msi|zip|7z|rar|evtx|py|dat|ini|cfg|"
                      r"iso|img|docx?|xlsx?|pdf|bin|cab|scr|jar|dmp|bak|cpl|ocx|p7b)$", re.I)
DOMAIN_TOKEN = re.compile(r"(?<![\w.-])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?![\w-])")
IPV4_TOKEN = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
TLD_COLLISION = ("zip", "sh", "py", "mov", "cab")  # real top-level domains that are also file extensions
# Generic top-level domains a dotted token is checked against (any two-letter label counts as a country code). A token
# whose last label is neither, or is a CamelCase identifier (System.Net.WebClient), is code, not a domain.
GTLDS = frozenset("""
com net org edu gov mil int info biz name pro mobi asia tel travel jobs cat coop aero museum post arpa
xyz top online site app dev cloud shop store tech live club click link work space website icu buzz fun page blog news
vip win bid loan men date stream download racing review trade party science cricket accountant faq gdn kim ltd
email digital agency solutions services support network systems software security host hosting world today life
media group company center global zone one red blue pink black business finance money bank capital ventures
academy school college university energy express exchange market markets direct pw cyou rest bond sbs cfd lol
monster quest beauty hair skin makeup surf mom porn sex adult casino bet poker games game social chat
amazon google microsoft apple aws azure windows office gmail youtube
zip mov example test invalid localhost local onion""".split())
DEFANGED = re.compile(r"\d{1,3}(?:\s*\[\.\]\s*\d{1,3}){3}|\[\.\]|hxxps?://", re.I)
IPV6_TOKEN = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
CRED_TEXT = re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey)\s*[:=]\s*\S{4,}|\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")


def _strings(v):
    """Every string value in an event (field names are not checked: they are schema, not data)."""
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


def guard(events: list[dict], allow: tuple[str, ...] | list[str] = ()) -> list[str]:
    """Keep real indicators and secrets out of synthetic events sent to a tenant.
    A dotted token whose last label is a known generic top-level domain or a two-letter country code must be a reserved
    example domain. `allow` lists exact tokens the operator has confirmed are not domains (an event type such as
    user.mfa.factor.activate); they skip the domain check only, and the seed output records them."""
    allowed = {str(a).lower() for a in allow}
    problems = []
    for e in events:
        for s in _strings(e):
            if SECRETISH.search(s) or CRED_TEXT.search(s):
                problems.append("an event contains a key-, token- or password-like string")
            if DEFANGED.search(s):
                problems.append("an event contains a defanged indicator; use a documentation-range IP or example domain instead")
            for ip in IPV4_TOKEN.findall(s):
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    problems.append(f"IP-like value {ip} does not parse; use a plain documentation-range IP")
                    continue
                if not any(addr in n for n in DOC_NETS):
                    problems.append(f"IP {ip} is not in a documentation or private range")
            for tok in IPV6_TOKEN.findall(s):
                try:
                    addr = ipaddress.ip_address(tok)
                except ValueError:
                    continue
                if not any(addr.version == n.version and addr in n for n in DOC_NETS):
                    problems.append(f"IP {tok} is not in a documentation or private range")
            for tok in DOMAIN_TOKEN.findall(s):
                host = tok.lower()
                if host in allowed:
                    continue  # confirmed by the operator as not a domain (recorded in guardOverrides)
                if IPV4_TOKEN.fullmatch(host):
                    continue  # an address, checked above
                ext = host.rsplit(".", 1)[-1]
                if FILE_EXT.search(host) and (host.count(".") == 1 or ext not in TLD_COLLISION):
                    continue  # a file name; multi-label names ending in a real TLD such as .zip are still checked
                if not re.search(r"\.[a-z][a-z0-9-]*[a-z0-9]$", host) or re.fullmatch(r"[\d.]+", host):
                    continue  # version numbers and similar, no alphabetic top-level label
                last = tok.rsplit(".", 1)[-1]
                if re.search(r"[a-z][A-Z]", last) or (len(last) != 2 and last.lower() not in GTLDS):
                    continue  # a code identifier such as Net.WebClient: the last label is no known top-level domain
                if not SAFE_DOMAIN.search(host):
                    problems.append(f"domain {host} is not a reserved example domain")
    return sorted(set(problems))


def rule_queries(spec: dict) -> list[tuple[str, str]]:
    out = []
    if spec.get("type") == "correlation" or spec.get("correlation"):
        for i, s in enumerate((spec.get("correlation") or {}).get("subQueries") or []):
            out.append((f"subQuery[{i}]", s.get("query", "")))
    elif spec.get("firstSeen"):
        out.append(("firstSeen", spec["firstSeen"].get("query") or spec.get("query") or ""))
    elif spec.get("query"):
        out.append(("query", spec["query"]))
    return out


ASSET_KEYS = ("device_agentid", "device_host", "device_assetid", "device_agentuuid", "device_ip")
ASSET_PLACEHOLDERS = ("agent_uuid", "agent_id", "asset_id", "user", "serial")
SAFE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,127}$")
SAFE_LABEL = re.compile(r"^[A-Za-z0-9 _.-]{1,128}$")


def load_assets(obj) -> tuple[list[dict], list[str]]:
    """Endpoint table rows as dicts, one per distinct host (first row wins), plus problems found.
    Accepts {"columnNames": [...], "rows": [[...]]} or a list of objects."""
    if isinstance(obj, dict) and isinstance(obj.get("columnNames"), list) and isinstance(obj.get("rows"), list):
        cols = obj["columnNames"]
        rows = [dict(zip(cols, r)) for r in obj["rows"] if isinstance(r, list)]
    elif isinstance(obj, list):
        rows = [r for r in obj if isinstance(r, dict)]
    else:
        return [], ["--assets is neither a columnNames/rows table nor a list of endpoint objects"]
    out, seen, incomplete = [], set(), 0
    for r in rows:
        if any(r.get(k) in (None, "") for k in ASSET_KEYS):
            incomplete += 1
            continue
        host = str(r["device_host"]).lower()
        if host in seen:
            continue
        seen.add(host)
        out.append({k: (str(v) if v is not None else None) for k, v in r.items()})
    problems = [f"{incomplete} endpoint row(s) lack one of {', '.join(ASSET_KEYS)} and were skipped"] if incomplete else []
    return out, problems


def _internal_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in DOC_NETS)


def _uses(raw_events: list, name: str) -> bool:
    return any("{" + name + "}" in s for e in raw_events for s in _strings({k: v for k, v in e.items() if not k.startswith("_")}))


def _stages(q: str) -> list[str]:
    """Pipeline stages after the initial filter, each without its leading pipe."""
    out, rest = [], split_initial(q)[1]
    while rest:
        stage, rest = split_initial(rest[1:])
        out.append(stage)
    return out


def _top_split(s: str, sep: str = ",") -> list[str]:
    parts, depth, cur, masked = [], 0, [], strip_strings(s)
    for ch, m in zip(s, masked):
        if m == "(":
            depth += 1
        elif m == ")":
            depth -= 1
        if m == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _group_by(stage: str) -> list[tuple[str, str]] | None:
    """(output name, source field) for each field key of a `group ... by ...` stage; None when it is not one.
    Keys that are expressions (timebucket(...), arithmetic) are not event fields and are left out."""
    if not re.match(r"group\b", stage, re.I):
        return None
    masked = strip_strings(stage)
    depth, at = 0, None
    for m in re.finditer(r"[()]|\bby\b", masked, re.I):
        tok = m.group(0)
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
        elif depth == 0:
            at = m.end()
    if at is None:
        return []
    keys = []
    for item in _top_split(stage[at:]):
        name, src = item, item
        m = re.match(r"^(\"[^\"]+\"|[A-Za-z_][\w.]*)\s*=(?!=)\s*(.+)$", item)
        if m:
            name, src = m.group(1), m.group(2).strip()
        name, src = name.strip('"'), src.strip()
        if src.startswith('"') and src.endswith('"') and len(src) > 1:
            src = src[1:-1]
        elif not FIELD_RE.match(src):
            continue
        keys.append((name, src))
    return keys


def group_key_fields(spec: dict) -> list[list[str]]:
    """Fields every positive case must hold constant, as alias groups (any one alias carries the value).
    Scheduled: the keys of the first `| group ... by` stage that every later group stage keeps (a key a later stage
    drops is allowed to vary, as the accounts in a spray do). Correlation: correlation.entitiesAndFields."""
    rtype = spec.get("type")
    if rtype == "scheduled":
        stages = [g for g in (_group_by(st) for st in _stages(spec.get("query") or "")) if g is not None]
        if not stages:
            return []
        first, later = stages[0], stages[1:]
        return [[src] for name, src in first if all(name in {s for _, s in st} for st in later)]
    if rtype == "correlation" or spec.get("correlation"):
        out = []
        for g in (spec.get("correlation") or {}).get("entitiesAndFields") or []:
            fields = [g] if isinstance(g, str) else [f for f in g if isinstance(f, str)] if isinstance(g, list) else []
            if fields:
                out.append(fields)
        return out
    return []


def group_key_checks(spec: dict, cases: list[tuple[str, list[dict]]]) -> list[dict]:
    keys = group_key_fields(spec)
    checks = []
    for dl_case, evs in cases:
        for aliases in keys:
            label = "|".join(aliases)
            vals = []
            for e in evs:
                v = next((e[a] for a in aliases if e.get(a) not in (None, "")), None)
                vals.append(None if v is None else str(v))
            base = {"check": "K_group_keys", "case": dl_case, "query": "group keys", "field": label, "expected": True}
            if not evs or all(v is None for v in vals):
                checks.append(dict(base, matched=None, ok=None, how=f"no live event of the case carries {label}"))
            elif None in vals:
                checks.append(dict(base, matched=False, ok=False,
                                   how=f"{vals.count(None)} of {len(vals)} live event(s) lack {label}: they fall outside the rule's group"))
            elif len(set(vals)) > 1:
                checks.append(dict(base, matched=False, ok=False,
                                   how=f"{label} takes {len(set(vals))} values across the case: the rule splits it into separate groups"))
            else:
                checks.append(dict(base, matched=True, ok=True, how=f"every live event carries the same {label}"))
    return checks


def enrich_parser(tag: str, ds: str, cfg: dict) -> tuple[dict | None, list[str]]:
    lookup = cfg.get("lookupTable") or "assetEndpointByIp"
    ip_field = cfg.get("ipField") or "ipAddress"
    ds_name = cfg.get("dataSourceName") or ds
    errs = []
    if not SAFE_NAME.match(str(lookup)):
        errs.append(f"test.enrichment.lookupTable {lookup!r} must be letters, digits and underscores")
    if not FIELD_RE.match(str(ip_field)):
        errs.append(f"test.enrichment.ipField {ip_field!r} is not a field name")
    if not SAFE_LABEL.match(str(ds_name)):
        errs.append(f"test.enrichment.dataSourceName {ds_name!r} must be letters, digits, spaces, dots, dashes or underscores")
    if errs:
        return None, errs
    with open(PARSER_TEMPLATE, encoding="utf-8") as fh:
        content = fh.read()
    for k, v in (("lookupTable", lookup), ("ipField", ip_field), ("dataSourceName", ds_name)):
        content = content.replace("{{" + k + "}}", v)
    name = f"dltest_enrich_{tag.lower()}"
    return {"path": f"/logParsers/{name}", "name": name, "content": content, "ipField": ip_field}, []


def _line(e: dict, parser: bool = False) -> str:
    drop = ("_route", "timestamp", "time") if parser else ("_route",)  # the parser route keeps its own time handling
    return json.dumps({k: v for k, v in e.items() if k not in drop}, separators=(",", ":"))


def agent_ids(obj, account: str | None = None, site: str | None = None) -> set[str] | None:
    """Agent ids from a /web/api/v2.1/agents response ({"data": [...]}) or its data list; None when the shape is unknown.
    With account, only agents whose accountId is that account count (a list fetched with a multi-account token can hold
    agents of other accounts); with site, only agents whose siteId is that site."""
    rows = obj.get("data") if isinstance(obj, dict) else obj
    if not isinstance(rows, list):
        return None
    return {str(r["id"]) for r in rows if isinstance(r, dict) and r.get("id") not in (None, "")
            and (account is None or str(r.get("accountId")) == str(account))
            and (site is None or str(r.get("siteId")) == str(site))}


def select_endpoints(endpoints: list[dict], agents=None, offset: int = 0,
                     account: str | None = None, site: str | None = None) -> tuple[list[dict], dict, list[str]]:
    """Keep only endpoints whose agent is in the account's agent list (when given; with account, only agents whose
    accountId is the run's account; with site, only agents of that site), then rotate the list by offset so parallel
    runs bind different endpoints. Returns (endpoints, report, problems)."""
    report: dict = {"offset": offset, "tableSize": len(endpoints)}
    problems: list[str] = []
    if agents is not None:
        ids = agent_ids(agents, account, site)
        if ids is None:
            problems.append("--agents is neither a /web/api/v2.1/agents response nor its data list")
        else:
            kept = [e for e in endpoints if str(e.get("device_agentid")) in ids]
            report["skippedNotInAgents"] = len(endpoints) - len(kept)
            in_list = agent_ids(agents) or set()
            if account is not None:
                report["account"] = str(account)
                in_account = agent_ids(agents, account) or set()
                report["skippedOtherAccount"] = sum(1 for e in endpoints if str(e.get("device_agentid")) in in_list - in_account)
            if site is not None:
                report["site"] = str(site)
                in_scope = agent_ids(agents, account) or set()
                report["skippedOtherSite"] = sum(1 for e in endpoints if str(e.get("device_agentid")) in in_scope - ids)
            endpoints = kept
    elif endpoints:
        report["warning"] = ("endpoint rows were not checked against the account" + (" or the site" if site else "")
                             + ": the endpoint table can name agents of other accounts and sites; pass --agents (and --account)")
    report["eligible"] = len(endpoints)
    if offset < 0:
        problems.append("--asset-offset must be 0 or more")
    elif endpoints:
        n = offset % len(endpoints)
        endpoints = endpoints[n:] + endpoints[:n]
    return endpoints, report, problems


# Fields the seeder writes itself: never part of the source's own schema.
SEED_OWN_FIELDS = {RUN_FIELD, "dl_case", "timestamp", "time", "dataSource.name", "dataSource.vendor",
                   "dataSource.category", "site.id", "device.uid", "class_uid", "_route"}


def seed_fields_off_schema(spec: dict, ds: str, events: list[dict]) -> list[str] | None:
    """Seeded fields the source does not carry, per the spec's field check (None when there is no field list for the
    source). A seed event the real source could never produce proves the rule against data that does not exist."""
    sf = (spec.get("fieldCheck") or {}).get("schemaFields") or {}
    known = next((v for k, v in sf.items() if str(k).lower() == str(ds).lower()), None) if isinstance(sf, dict) else None
    if not isinstance(known, list):
        return None
    have = set(known)
    return sorted({k for e in events for k in e if k not in SEED_OWN_FIELDS and k not in have})


def seed(spec: dict, tag: str, now_ns: int | None = None, allow_unknown: bool = False, assets=None,
         agents=None, asset_offset: int = 0, allow_tokens: list[str] | None = None, account: str | None = None,
         site: str | None = None) -> dict:
    check_tag(tag)
    test = spec.get("test") or {}
    ds = test.get("dataSource", "DetectionLab Golden")
    hosts = re.findall(r"serverHost\s*==?\s*(['\"])(.*?)\1", " ".join(str(q or "") for _, q in spec_queries(spec)))
    host_anchor = test.get("serverHost") or (hosts[0][1] if hosts else None)
    now_ns = now_ns or time.time_ns()
    rtype = spec.get("type") or ("correlation" if spec.get("correlation") else "uebafirstseen" if spec.get("firstSeen") else None)
    events, baseline, checks, pos_p, neg_p, errors = [], [], [], [], [], []
    queries = rule_queries(spec)
    all_cases = [("positive", c) for c in test.get("positives") or []] + [("negative", c) for c in test.get("negatives") or []]
    raw_all = [e for _, c in all_cases for e in c.get("events") or []]
    uses_parser = any(e.get("_route") == "parser" for e in raw_all)
    parser, perrs = enrich_parser(tag, ds, test.get("enrichment") or {}) if uses_parser else (None, [])
    errors += perrs
    ip_field = parser["ipField"] if parser else None

    endpoints = None
    asset_report: dict = {}
    if assets is not None:
        endpoints, aerrs = load_assets(assets)
        errors += aerrs
        endpoints, asset_report, serrs = select_endpoints(endpoints, agents, asset_offset, account, site)
        errors += serrs
        asset_report["cases"] = len(all_cases)
        if len(endpoints) < len(all_cases):
            errors.append(f"{len(all_cases)} cases need {len(all_cases)} distinct endpoints; --assets has {len(endpoints)}. "
                          "Each case needs its own endpoint: add endpoints or drop cases")
        labels = [f"{k}:{c.get('label', '')}" for k, c in all_cases]
        if len(set(labels)) != len(labels):
            errors.append("case labels must be unique with --assets: caseAssets is keyed by case")
    else:
        for name in ASSET_PLACEHOLDERS:
            if _uses(raw_all, name):
                errors.append(f"the template uses {{{name}}}, which needs --assets")
    bind = endpoints is not None and rtype in REALTIME and test.get("bindDevice") is not False
    case_assets, case_live, case_ids = {}, [], {}
    case_ix = 0
    for kind, cases in (("positive", test.get("positives") or []), ("negative", test.get("negatives") or [])):
        for n, case in enumerate(cases, 1):
            short = f"{'p' if kind == 'positive' else 'n'}{n}"
            subs = {"principal": f"dl-{tag}-{short}@example.com", "host": f"dl-{tag}-{short}-host", "tag": tag,
                    "ip": f"{'203.0.113' if kind == 'positive' else '198.51.100'}.{10 + n}",
                    "case_id": secrets.token_hex(16)}
            ep = endpoints[case_ix] if endpoints is not None and case_ix < len(endpoints) else None
            case_ix += 1
            dl_case = f"{kind}:{case.get('label', short)}"
            ids = [subs["principal"], subs["host"], subs["ip"]]
            if ep:
                if not _internal_ip(ep["device_ip"]):
                    errors.append(f"endpoint for case {dl_case!r} has IP {ep['device_ip']}, which is not internal: "
                                  "choose endpoints with private (internal) IPs")
                if ep.get("device_serial") in (None, "") and _uses(case.get("events") or [], "serial"):
                    errors.append(f"the template uses {{serial}} but the endpoint for case {dl_case!r} has no device_serial")
                subs.update({"host": ep["device_host"], "ip": ep["device_ip"], "agent_uuid": ep["device_agentuuid"],
                             "agent_id": ep["device_agentid"], "asset_id": ep["device_assetid"],
                             "user": ep.get("device_lastuser") or f"dl-{tag}-{short}-user", "serial": ep.get("device_serial") or ""})
                case_assets[dl_case] = {"name": ep["device_host"], "agentId": ep["device_agentid"],
                                        "assetId": ep["device_assetid"], "agentUuid": ep["device_agentuuid"],
                                        "principal": subs["principal"]}  # tells this case's alert apart from another case's
                ids = [subs["principal"], ep["device_host"], ep["device_ip"], ep["device_agentid"], ep["device_host"]]
            (pos_p if kind == "positive" else neg_p).extend(ids)
            case_ids[dl_case] = list(dict.fromkeys(ids))
            live = []
            for j, raw in enumerate(case.get("events") or []):
                ev = _fill({k: v for k, v in raw.items() if not k.startswith("_")}, subs)
                routed = raw.get("_route") == "parser"
                if ep:
                    if "endpoint.name" in ev:
                        ev["endpoint.name"] = ep["device_host"]
                    if "agent.uuid" in ev:
                        ev["agent.uuid"] = ep["device_agentuuid"]
                    if routed:
                        ev[ip_field or "ipAddress"] = ep["device_ip"]  # the parser binds the endpoint by this IP
                    elif bind and ev.get("device.uid") in (None, ""):
                        ev["device.uid"] = ep["device_agentid"]
                        ev.setdefault("class_uid", 1007)
                if host_anchor:
                    ev.setdefault("serverHost", host_anchor)  # the rule finds this source by its host, not its name
                ev.setdefault("dataSource.name", ds)
                ev.setdefault("dataSource.vendor", "DetectionLab")
                ev.setdefault("dataSource.category", "security")
                if site:
                    ev["site.id"] = str(site)  # a site-scoped rule alerts only on events that carry its site.id (measured)
                ev[RUN_FIELD] = tag  # injected last so a template cannot override it
                ev["dl_case"] = dl_case
                phase = raw.get("_phase", "live")
                off = int(raw.get("_offsetSeconds", 0))
                if phase == "baseline":
                    off = min(off, 0) - 3600  # an hour before the live events, inside any First Seen window
                ev["timestamp"] = str(now_ns + off * 1_000_000_000)
                # HEC /event ignores timestamp in every form (measured 2026-12-09) and honours a top-level time in epoch
                # seconds: time is what places the event, so _offsetSeconds takes effect
                ev["time"] = round((now_ns + off * 1_000_000_000) / 1e9, 3)
                if routed:
                    ev["_route"] = "parser"
                (baseline if phase == "baseline" else events).append(ev)
                expect_match = raw.get("_expectMatch")
                if phase != "baseline" and expect_match is not False:
                    live.append(ev)
                for qlabel, q in queries:
                    want = expect_match if expect_match is not None else (kind == "positive" and len(queries) == 1)
                    if expect_match is None and len(queries) > 1:
                        want = None  # sequence legs: the case as a whole is judged by the rule, not per event
                    got, how = matches(q, {k: v for k, v in ev.items() if k != "_route"})
                    ok = None if (got is None or want is None) else (got == want)
                    checks.append({"case": ev["dl_case"], "event": j, "query": qlabel, "expected": want, "matched": got, "how": how, "ok": ok})
            if kind == "positive":
                case_live.append((dl_case, live))
    if len(queries) > 1:
        # every sub-query must be satisfied by at least one event of every positive case
        for case in sorted({c["case"] for c in checks if c["case"].startswith("positive")}):
            for qlabel, _ in queries:
                vals = [c["matched"] for c in checks if c["case"] == case and c["query"] == qlabel and "event" in c]
                hit = True if any(v is True for v in vals) else (None if any(v is None for v in vals) else False)
                checks.append({"case": case, "query": qlabel, "expected": True, "matched": hit, "how": "sequence leg covered", "ok": hit})
    checks += group_key_checks(spec, case_live)
    g = guard(events + baseline, allow_tokens or [])

    def content(evs: list[dict]) -> str:
        return "\n".join(_line(e) for e in evs if e.get("_route") != "parser")

    def parser_content(evs: list[dict]) -> str:
        return "\n".join(_line(e, parser=True) for e in evs if e.get("_route") == "parser")

    def batched(evs: list[dict]) -> list[str]:
        times: dict[str, list[dict]] = {}
        for e in evs:
            if e.get("_route") != "parser":
                times.setdefault(e["timestamp"], []).append(e)
        return ["\n".join(_line(e) for e in times[t]) for t in sorted(times, key=int)]

    n_pos = len(test.get("positives") or [])

    def phase(prefix: str) -> dict:
        # staged proof: negatives go in first and must stay silent, then positives; an alert is then attributable by time
        evs = [e for e in events if str(e.get("dl_case", "")).startswith(prefix)]
        out = {"events": evs, "logContent": content(evs), "batches": batched(evs)}
        if parser:
            out["parserContent"] = parser_content(evs)
        return out
    base = {"events": baseline, "logContent": content(baseline)}
    if parser:
        base["parserContent"] = parser_content(baseline)
    failed = [c for c in checks if c["ok"] is False]
    unknown = [c for c in checks if c["ok"] is None and c["expected"] is not None]
    off_schema = seed_fields_off_schema(spec, ds, events + baseline)
    first_host = ((spec.get("entities") or [{}])[0] or {}).get("kind") == "host"
    out = {"tag": tag, "dataSource": ds, "events": events,
           "hec": {"endpoint": "event", "logContent": content(events)},
           "baseline": base,
           "batches": batched(events),
           "phases": {"negatives": phase("negative"), "positives": phase("positive")},
           "expect": {"positivePrincipals": list(dict.fromkeys(pos_p)), "negativePrincipals": list(dict.fromkeys(neg_p)),
                      "ruleType": spec.get("type"), "positiveCases": n_pos, "caseIds": case_ids},
           "caseAssets": case_assets,
           "assetSelection": asset_report,
           "guardOverrides": sorted(set(allow_tokens or [])),
           "expectDevice": endpoints is not None and (first_host or bind),
           "checks": checks, "guard": g, "errors": errors, "fieldsOffSchema": off_schema, "failedChecks": len(failed), "unknownChecks": len(unknown),
           "ok": not g and not errors and not failed and bool(pos_p) and (allow_unknown or not unknown)}
    if parser:
        out["enrichParser"] = {k: parser[k] for k in ("path", "name", "content")}
    if site:
        out["site"] = str(site)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec")
    ap.add_argument("--tag", required=True)
    ap.add_argument("--now-ns", type=int)
    ap.add_argument("--allow-unknown", action="store_true", help="accept checks the offline evaluator cannot decide (record why in the packet)")
    ap.add_argument("--assets", help="endpoint table (columnNames/rows or a list of objects): one real endpoint per case")
    ap.add_argument("--agents", help="GET /web/api/v2.1/agents response for the account: endpoint rows whose agent is not in it are skipped")
    ap.add_argument("--allow-token", action="append", default=[], metavar="TOKEN",
                    help="an exact dotted token that is not a domain (an event type); skips the domain guard for it only and is "
                         "recorded in guardOverrides. Repeat for several")
    ap.add_argument("--account", help="the run's account id: with --agents, endpoint rows whose agent belongs to another "
                                      "account are skipped (assetSelection.skippedOtherAccount)")
    ap.add_argument("--site", help="the site of a site-scoped proof rule: stamps site.id on every event, and with --agents "
                                   "skips endpoint rows whose agent is in another site (assetSelection.skippedOtherSite)")
    ap.add_argument("--asset-offset", type=int, default=0,
                    help="rotate the endpoint list by N before binding cases: space parallel runs by their case counts")
    a = ap.parse_args(argv)
    r = seed(load_json(a.spec), a.tag, a.now_ns, a.allow_unknown, assets=load_json(a.assets) if a.assets else None,
             agents=load_json(a.agents) if a.agents else None, asset_offset=a.asset_offset, allow_tokens=a.allow_token,
             account=a.account, site=a.site)
    emit(r)
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
