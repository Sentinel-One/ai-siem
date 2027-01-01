#!/usr/bin/env python3
"""A local evidence store, so a later session reuses what an earlier one proved instead of redoing it.

Usage:
  dl_evidence.py [--dir DIR] add --kind K --subject key=value[,key=value] --title T --citation C
                 [--data file.json | --file path] [--valid-days N] [--supersedes ID]
  dl_evidence.py [--dir DIR] find [--kind K] [--subject key=value[,..]] [--text Q] [--include-stale]
  dl_evidence.py [--dir DIR] show ID
  dl_evidence.py [--dir DIR] stale
  dl_evidence.py [--dir DIR] monitor-snapshot monitors.json --subject monitor=NAME [--citation C] [--title T]
  dl_evidence.py [--dir DIR] import-validation validation.jsonl [--measured-at ISO]

The store lives in the user's working folder (default ./detection-evidence), never in the skill repository: a write
whose directory resolves inside the repository is refused. Layout: one JSON file per record under DIR/records/, copied
files under DIR/files/<id>/, and DIR/index.json, rebuilt on every write. Every write goes to a temporary file first and
is moved into place with os.replace, so a reader never sees a half-written record or index.

Record (dl-evidence/1):
  {"schema", "id", "kind", "subject": {"rule"?, "monitor"?, "source"?, "useCase"?}, "title", "createdAt",
   "validDays", "citation", "data"? | "file"?: {"name", "path", "sha256", "bytes"}, "supersedes"?}
The id is stable: kind, a slug of the subject and the first 12 hex digits of the SHA-256 of the content. Adding the same
content twice returns the existing record.

Kinds and their default validity in days: profile 30, backtest 30, disposition 90, monitor 90, finding 90, diff 90,
change 90, proof 180. A record past its validity is stale; a record named by another record's supersedes is
superseded. find hides both by default and always says how many it hid; --include-stale lists them, marked, never as
current decisions. Every find and show result carries ageDays, stale and status.

Refused (exit 2): files over 5 MB, content that looks like a secret (a JWT, a GitHub or Slack token, an AWS access key
id, a private key header), an unknown kind or subject key, a supersedes id not in the store. Not found (show) exits 1.
Offline, stdlib only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import emit, load_json  # noqa: E402

SCHEMA = "dl-evidence/1"
INDEX_SCHEMA = "dl-evidence-index/1"
FIND_SCHEMA = "dl-evidence-find/1"
DEFAULT_DIR = "./detection-evidence"
VALID_DAYS = {"profile": 30, "backtest": 30, "disposition": 90, "monitor": 90, "finding": 90,
              "proof": 180, "diff": 90, "change": 90}
KINDS = tuple(VALID_DAYS)
SUBJECT_KEYS = ("rule", "monitor", "source", "useCase")
MAX_BYTES = 5 * 1024 * 1024
ID_RE = re.compile(r"^[a-z]+-[a-z0-9-]*-[0-9a-f]{12}$")
SECRET_PATTERNS = (
    ("a JWT", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.")),
    ("a GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("a Slack token", re.compile(r"\bxox[bpars]-[A-Za-z0-9-]{10,}")),
    ("an AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("a private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)
TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


# --------------------------------------------------------------------------- helpers

def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def parse_time(s: Any) -> dt.datetime:
    if isinstance(s, dt.datetime):
        return s if s.tzinfo else s.replace(tzinfo=dt.timezone.utc)
    if not isinstance(s, str) or not s.strip():
        raise ValueError(f"not a timestamp: {s!r}")
    t = s.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    try:
        v = dt.datetime.fromisoformat(t)
    except ValueError:
        raise ValueError(f"not an ISO 8601 timestamp: {s!r}") from None
    return v if v.tzinfo else v.replace(tzinfo=dt.timezone.utc)


def fmt_time(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime(TS_FMT)


def parse_subject(text: Any) -> dict:
    """'rule=abc,monitor=x' -> {"rule": "abc", "monitor": "x"}; a dict passes through after the same checks."""
    if isinstance(text, dict):
        pairs = list(text.items())
    else:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("--subject is empty: give key=value pairs (rule, monitor, source, useCase)")
        pairs = []
        for part in text.split(","):
            if "=" not in part:
                raise ValueError(f"subject part {part!r} is not key=value")
            k, v = part.split("=", 1)
            pairs.append((k.strip(), v.strip()))
    out = {}
    for k, v in pairs:
        if k not in SUBJECT_KEYS:
            raise ValueError(f"unknown subject key {k!r}: use {', '.join(SUBJECT_KEYS)}")
        if not isinstance(v, str) or not v:
            raise ValueError(f"subject {k} has no value")
        out[k] = v
    if not out:
        raise ValueError("subject names nothing")
    return out


def _slug(subject: dict) -> str:
    raw = "-".join(subject[k] for k in SUBJECT_KEYS if k in subject).lower()
    return re.sub(r"[^a-z0-9]+", "-", raw).strip("-")[:40].strip("-") or "x"


def _repo_root() -> str | None:
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def _guard_dir(store: str) -> None:
    root = _repo_root()
    if not root:
        return
    real, rroot = os.path.realpath(store), os.path.realpath(root)
    if real == rroot or real.startswith(rroot + os.sep):
        raise ValueError(f"the evidence store must live outside the skill repository ({rroot}): pass --dir with a "
                         "path in your working folder")


def scan_secrets(text: str, what: str) -> None:
    for label, pat in SECRET_PATTERNS:
        if pat.search(text):
            raise ValueError(f"{what} looks like it holds {label}: evidence is never stored with credentials; "
                             "remove it and add the record again")


def _whole_days(v: Any) -> int:
    bad = ValueError(f"--valid-days must be a whole number of days greater than 0, got {v!r}")
    if isinstance(v, bool) or (isinstance(v, float) and not v.is_integer()):
        raise bad
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise bad from None
    if n <= 0:
        raise bad
    return n


def _check_size(path: str) -> int:
    size = os.path.getsize(path)
    if size > MAX_BYTES:
        raise ValueError(f"{path} is {size:,} bytes, over the {MAX_BYTES:,}-byte limit: store a summary or a citation")
    return size


def _atomic_write_json(path: str, obj: Any) -> None:
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=False)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _atomic_copy(src: str, dst: str) -> None:
    d = os.path.dirname(dst)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    os.close(fd)
    try:
        shutil.copyfile(src, tmp)
        os.replace(tmp, dst)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- store

def records_dir(store: str) -> str:
    return os.path.join(store, "records")


def load_records(store: str) -> list[dict]:
    rd = records_dir(store)
    if not os.path.isdir(rd):
        return []
    out = []
    for name in sorted(os.listdir(rd)):
        if not name.endswith(".json") or name.startswith("."):
            continue
        try:
            with open(os.path.join(rd, name), encoding="utf-8") as fh:
                rec = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("schema") == SCHEMA and rec.get("id"):
            out.append(rec)
    return out


def rebuild_index(store: str, now: dt.datetime | None = None) -> dict:
    recs = load_records(store)
    idx = {"schema": INDEX_SCHEMA, "updatedAt": fmt_time(now or utcnow()), "count": len(recs),
           "records": [{k: r.get(k) for k in ("id", "kind", "subject", "title", "createdAt", "validDays", "citation",
                                              "supersedes") if k in r} for r in recs]}
    _atomic_write_json(os.path.join(store, "index.json"), idx)
    return idx


def annotate(rec: dict, all_recs: list[dict], now: dt.datetime, store: str | None = None) -> dict:
    """The record with its age and freshness: ageDays, stale, supersededBy, status."""
    out = dict(rec)
    try:
        age = (now - parse_time(rec.get("createdAt"))).total_seconds() / 86400.0
    except ValueError:
        age = None
    valid = rec.get("validDays")
    out["ageDays"] = None if age is None else round(age, 2)
    out["stale"] = True if age is None or not isinstance(valid, (int, float)) else age > valid
    by = [r["id"] for r in all_recs if r.get("supersedes") == rec.get("id")]
    out["supersededBy"] = by
    out["status"] = "superseded" if by else ("stale" if out["stale"] else "current")
    if out["status"] != "current":
        out["warning"] = (f"{out['status']}: not a current decision; re-verify before relying on it"
                          if out["status"] == "stale" else
                          f"superseded by {', '.join(by)}: use the newer record")
    if store and isinstance(rec.get("file"), dict) and rec["file"].get("path"):
        out["filePath"] = os.path.abspath(os.path.join(store, rec["file"]["path"]))
    return out


def add(store: str, kind: str, subject: Any, title: str, citation: str, data: Any = None, file: str | None = None,
        valid_days: Any = None, supersedes: str | None = None, now: dt.datetime | None = None) -> tuple[dict, bool]:
    """Store a record; returns (annotated record, created). Same content twice returns the existing record."""
    now = now or utcnow()
    if kind not in KINDS:
        raise ValueError(f"unknown kind {kind!r}: use {', '.join(KINDS)}")
    subj = parse_subject(subject)
    if not isinstance(title, str) or not title.strip():
        raise ValueError("--title is empty")
    if not isinstance(citation, str) or not citation.strip():
        raise ValueError("--citation is empty: say where the evidence came from (query id, alert id, file, url)")
    if data is not None and file is not None:
        raise ValueError("give --data or --file, not both")
    vd = VALID_DAYS[kind] if valid_days is None else _whole_days(valid_days)
    _guard_dir(store)
    scan_secrets(title, "the title")
    scan_secrets(citation, "the citation")
    scan_secrets(json.dumps(subj), "the subject")
    content: dict = {"kind": kind, "subject": subj, "title": title.strip(), "citation": citation.strip()}
    if data is not None:
        text = json.dumps(data, sort_keys=True)
        if len(text.encode("utf-8")) > MAX_BYTES:
            raise ValueError(f"the data is over the {MAX_BYTES:,}-byte limit: store a summary or a citation")
        scan_secrets(text, "the data")
        content["data"] = data
    fmeta = None
    if file is not None:
        if not os.path.isfile(file):
            raise ValueError(f"no such file: {file}")
        size = _check_size(file)
        with open(file, "rb") as fh:
            scan_secrets(fh.read().decode("latin-1"), f"the file {os.path.basename(file)}")
        fmeta = {"name": os.path.basename(file), "sha256": _sha256_file(file), "bytes": size}
        content["fileSha256"] = fmeta["sha256"]
    all_recs = load_records(store)
    if supersedes:
        if not any(r["id"] == supersedes for r in all_recs):
            raise ValueError(f"supersedes {supersedes!r}: no such record in {store}")
        content["supersedes"] = supersedes
    digest = hashlib.sha256(json.dumps(content, sort_keys=True).encode("utf-8")).hexdigest()[:12]
    rid = f"{kind}-{_slug(subj)}-{digest}"
    if supersedes == rid:
        raise ValueError("a record cannot supersede itself")
    existing = next((r for r in all_recs if r["id"] == rid), None)
    if existing:
        current = annotate(existing, all_recs, now, store)
        if current["status"] != "stale":
            return current, False
        # Same content, re-verified after it went stale: restart its validity window.
        existing = dict(existing, createdAt=fmt_time(now), refreshedFrom=existing.get("createdAt"))
        _atomic_write_json(os.path.join(records_dir(store), rid + ".json"), existing)
        rebuild_index(store, now)
        all_recs = [existing if r["id"] == rid else r for r in all_recs]
        return annotate(existing, all_recs, now, store), True
    rec = {"schema": SCHEMA, "id": rid, "kind": kind, "subject": subj, "title": content["title"],
           "createdAt": fmt_time(now), "validDays": vd, "citation": content["citation"]}
    if data is not None:
        rec["data"] = data
    if fmeta:
        rel = os.path.join("files", rid, fmeta["name"])
        _atomic_copy(file, os.path.join(store, rel))
        fmeta["path"] = rel
        rec["file"] = fmeta
    if supersedes:
        rec["supersedes"] = supersedes
    _atomic_write_json(os.path.join(records_dir(store), rid + ".json"), rec)
    rebuild_index(store, now)
    all_recs.append(rec)
    return annotate(rec, all_recs, now, store), True


def _matches(rec: dict, kind: str | None, subject: dict | None, text: str | None) -> bool:
    if kind and rec.get("kind") != kind:
        return False
    if subject:
        rs = rec.get("subject") or {}
        if any(rs.get(k) != v for k, v in subject.items()):
            return False
    if text:
        hay = " ".join([str(rec.get("id", "")), str(rec.get("title", "")), str(rec.get("citation", "")),
                        json.dumps(rec.get("subject") or {})]).lower()
        if text.lower() not in hay:
            return False
    return True


def find(store: str, kind: str | None = None, subject: Any = None, text: str | None = None,
         include_stale: bool = False, now: dt.datetime | None = None) -> dict:
    now = now or utcnow()
    if kind and kind not in KINDS:
        raise ValueError(f"unknown kind {kind!r}: use {', '.join(KINDS)}")
    subj = parse_subject(subject) if subject else None
    out = {"schema": FIND_SCHEMA, "dir": os.path.abspath(store), "results": [], "excluded": {"stale": 0, "superseded": 0},
           "notes": []}
    if not os.path.isdir(records_dir(store)):
        out["notes"].append(f"no evidence store at {os.path.abspath(store)}: nothing recorded yet")
        out["count"] = 0
        return out
    all_recs = load_records(store)
    for rec in all_recs:
        if not _matches(rec, kind, subj, text):
            continue
        a = annotate(rec, all_recs, now, store)
        if a["status"] != "current" and not include_stale:
            out["excluded"][a["status"]] += 1
            continue
        a.pop("data", None)
        a["hasData"] = "data" in rec
        out["results"].append(a)
    out["results"].sort(key=lambda r: r.get("createdAt") or "", reverse=True)
    out["count"] = len(out["results"])
    hidden = out["excluded"]["stale"] + out["excluded"]["superseded"]
    if hidden:
        out["notes"].append(f"{out['excluded']['stale']} stale and {out['excluded']['superseded']} superseded "
                            "records matched and are hidden; --include-stale lists them, marked, never as current")
    if include_stale and any(r["status"] != "current" for r in out["results"]):
        out["notes"].append("results marked stale or superseded are history, not current decisions: re-verify them")
    return out


def show(store: str, rid: str, now: dt.datetime | None = None) -> dict | None:
    if not isinstance(rid, str) or not ID_RE.match(rid):
        raise ValueError(f"not a record id: {rid!r}")
    all_recs = load_records(store)
    rec = next((r for r in all_recs if r["id"] == rid), None)
    return annotate(rec, all_recs, now or utcnow(), store) if rec else None


def stale(store: str, now: dt.datetime | None = None) -> dict:
    now = now or utcnow()
    all_recs = load_records(store)
    res = [annotate(r, all_recs, now, store) for r in all_recs]
    res = [r for r in res if r["stale"]]
    for r in res:
        r.pop("data", None)
    res.sort(key=lambda r: r.get("createdAt") or "")
    return {"schema": FIND_SCHEMA, "dir": os.path.abspath(store), "count": len(res), "results": res,
            "notes": ["expired records: re-verify or supersede them; never present one as current"] if res else []}


def monitor_snapshot(store: str, path: str, subject: Any, citation: str | None = None, title: str | None = None,
                     now: dt.datetime | None = None) -> tuple[dict, bool]:
    """Keep a copy of a /monitors file so migration can run later when /monitors cannot be read."""
    if not os.path.isfile(path):
        raise ValueError(f"no such file: {path}")
    if os.path.getsize(path) == 0:
        raise ValueError(f"{path} is empty: save the sdl_get_file result first")
    subj = parse_subject(subject)
    label = ", ".join(f"{k}={v}" for k, v in subj.items())
    return add(store, "monitor", subj, title or f"/monitors snapshot ({label})",
               citation or "sdl_get_file /monitors", file=path, now=now)


# --------------------------------------------------------------------------- validation records

WINDOW_RE = re.compile(r"(\d{4}-\d{2}-\d{2})(?:T[\d:]+Z?)?\s*\.\.\s*(\d{4}-\d{2}-\d{2})(?:T[\d:]+Z?)?")
REDACTED = re.compile(r"^\s*<?\s*redacted\s*>?\s*$", re.I)


def import_validation(store: str, path: str, now: dt.datetime | None = None, measured_at: str | None = None) -> dict:
    """Validation records (JSON lines: candidate, test, kind, window, label, result, rows, query_id, ...) into the
    store. A read-only query becomes a backtest record, an alert test a proof record. Each record is dated by the end
    of its measured window, so it goes stale from when it was measured, not from the import."""
    if not os.path.isfile(path):
        raise ValueError(f"no such file: {path}")
    now = now or utcnow()
    fallback = parse_time(measured_at) if measured_at else None
    out, skipped = [], []
    with open(path, encoding="utf-8") as fh:
        lines = [ln for ln in fh if ln.strip()]
    if not lines:
        raise ValueError(f"{path} holds no records")
    for n, line in enumerate(lines, 1):
        try:
            r = json.loads(line)
        except json.JSONDecodeError as e:
            raise ValueError(f"{path} line {n} is not JSON: {e}") from None
        cand, test = r.get("candidate"), r.get("test")
        if not (isinstance(cand, str) and cand.strip() and isinstance(test, str) and test.strip()):
            skipped.append({"line": n, "reason": "no candidate or test"})
            continue
        kind = "proof" if "alert" in str(r.get("kind", "")).lower() else "backtest"
        m = WINDOW_RE.search(str(r.get("window", "")))
        measured = parse_time(m.group(2) + "T23:59:59Z") if m else fallback
        if measured and measured > now:
            measured = now
        qid = r.get("query_id") or r.get("queryId")
        if qid and not REDACTED.match(str(qid)):
            citation = f"query id {qid}"
        else:
            citation = (f"{os.path.basename(path)} line {n}" + (" (query id redacted)" if qid else " (no query id)"))
        label = r.get("label")
        title = f"{cand} {test}" + (f" ({label})" if label else "")
        rec, created = add(store, kind, {"rule": cand.strip()}, title, citation, data=r, now=measured or now)
        out.append({"line": n, "id": rec["id"], "created": created, "status": rec.get("status"),
                    "measured": fmt_time(measured) if measured else None})
    return {"imported": sum(1 for x in out if x["created"]), "existing": sum(1 for x in out if not x["created"]),
            "skipped": skipped, "records": out,
            "notes": ["a record without a dated window (for example '7d') is dated by the import time: its age is "
                      "understated; pass --measured-at with the date the file was produced"]
            if any(x["measured"] is None for x in out) else []}


# --------------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default=DEFAULT_DIR, help="the evidence store (default ./detection-evidence)")
    ap.add_argument("--now", help=argparse.SUPPRESS)  # replay and tests: the clock to judge freshness against
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add")
    a.add_argument("--kind", required=True)
    a.add_argument("--subject", required=True)
    a.add_argument("--title", required=True)
    a.add_argument("--citation", required=True)
    g = a.add_mutually_exclusive_group()
    g.add_argument("--data")
    g.add_argument("--file")
    a.add_argument("--valid-days")
    a.add_argument("--supersedes")
    f = sub.add_parser("find")
    f.add_argument("--kind")
    f.add_argument("--subject")
    f.add_argument("--text")
    f.add_argument("--include-stale", action="store_true")
    s = sub.add_parser("show")
    s.add_argument("id")
    sub.add_parser("stale")
    m = sub.add_parser("monitor-snapshot")
    m.add_argument("monitors")
    m.add_argument("--subject", required=True)
    m.add_argument("--citation")
    m.add_argument("--title")
    iv = sub.add_parser("import-validation")
    iv.add_argument("file")
    iv.add_argument("--measured-at", help="date for records whose window has no date (ISO, e.g. 2027-01-15T00:00:00Z)")
    args = ap.parse_args(argv)
    try:
        now = parse_time(args.now) if args.now else utcnow()
        if args.cmd == "add":
            data = None
            if args.data:
                if not os.path.isfile(args.data):
                    raise ValueError(f"no such file: {args.data}")
                _check_size(args.data)
                try:
                    data = load_json(args.data)
                except ValueError as e:
                    raise ValueError(f"--data {args.data} is not JSON: {e}") from None
            rec, created = add(args.dir, args.kind, args.subject, args.title, args.citation, data=data, file=args.file,
                               valid_days=args.valid_days, supersedes=args.supersedes, now=now)
            emit({"created": created, "record": rec})
            return 0
        if args.cmd == "import-validation":
            emit(import_validation(args.dir, args.file, now, args.measured_at))
            return 0
        if args.cmd == "find":
            emit(find(args.dir, args.kind, args.subject, args.text, args.include_stale, now))
            return 0
        if args.cmd == "show":
            rec = show(args.dir, args.id, now)
            if rec is None:
                print(f"no record {args.id} in {os.path.abspath(args.dir)}", file=sys.stderr)
                return 1
            emit(rec)
            return 0
        if args.cmd == "stale":
            emit(stale(args.dir, now))
            return 0
        rec, created = monitor_snapshot(args.dir, args.monitors, args.subject, args.citation, args.title, now)
        emit({"created": created, "record": rec})
        return 0
    except (ValueError, OSError) as e:
        print(str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
