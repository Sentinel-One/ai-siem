#!/usr/bin/env python3
"""
Describe one Management Console API operation from the bundled swagger.

Resolves every `$ref` in the request body (with a guard for circular schemas)
and prints a flat field list, so a write call can be built without reading the
14 MB spec. Offline: reads only `spec/swagger_2_1.json`, never the tenant.

Usage:
    python3 scripts/describe_endpoint.py POST /web/api/v2.1/cloud-detection/rules
    python3 scripts/describe_endpoint.py PUT /web/api/v2.1/cloud-detection/rules/123
    python3 scripts/describe_endpoint.py GET /web/api/v2.1/agents --json

A concrete path (ids instead of `{placeholders}`) is matched to its template.
Hand-written notes for the operation, if any, are printed after the fields.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SKILL_DIR = Path(__file__).resolve().parent.parent
SPEC = SKILL_DIR / "spec" / "swagger_2_1.json"
NOTES_DIR = SKILL_DIR / "references" / "tags" / "_notes"
METHODS = ("get", "post", "put", "delete", "patch")


@lru_cache(maxsize=2)
def load_spec(path: str = str(SPEC)) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def resolve(spec: Dict[str, Any], schema: Any, seen: Tuple[str, ...] = ()) -> Any:
    """Inline every `$ref`. A schema met again on its own path becomes {"$circular": name}."""
    if isinstance(schema, dict):
        if "$ref" in schema:
            name = schema["$ref"].split("/")[-1]
            if name in seen:
                return {"$circular": name}
            return resolve(spec, spec.get("definitions", {}).get(name, {}), seen + (name,))
        return {k: resolve(spec, v, seen) for k, v in schema.items()}
    if isinstance(schema, list):
        return [resolve(spec, v, seen) for v in schema]
    return schema


def _type_of(s: Dict[str, Any]) -> str:
    if "$circular" in s:
        return f"object (circular: {s['$circular']})"
    if "type" in s:
        t = s["type"]
        if t == "array":
            inner = s.get("items") or {}
            return f"array of {_type_of(inner)}" if inner else "array"
        return str(t)
    for key in ("anyOf", "oneOf", "allOf"):
        if key in s:
            kinds = [_type_of(x) for x in s[key] if x.get("type") != "null"]
            return " | ".join(dict.fromkeys(kinds)) or "null"
    return "object" if "properties" in s else "any"


def _merge_all_of(s: Dict[str, Any]) -> Dict[str, Any]:
    if "allOf" not in s:
        return s
    merged: Dict[str, Any] = {k: v for k, v in s.items() if k != "allOf"}
    props: Dict[str, Any] = dict(merged.get("properties", {}))
    req: List[str] = list(merged.get("required", []))
    for part in s["allOf"]:
        part = _merge_all_of(part)
        props.update(part.get("properties", {}))
        req += part.get("required", [])
    merged["properties"], merged["required"] = props, req
    merged.setdefault("type", "object")
    return merged


def flatten(schema: Any, prefix: str = "", depth: int = 0, max_depth: int = 8) -> List[Dict[str, Any]]:
    """Return one row per field: path, type, required, enum, description."""
    rows: List[Dict[str, Any]] = []
    if not isinstance(schema, dict) or depth > max_depth:
        return rows
    schema = _merge_all_of(schema)
    required = set(schema.get("required", []))
    props = schema.get("properties")
    if not isinstance(props, dict):
        return rows
    for name, sub in props.items():
        sub = _merge_all_of(sub if isinstance(sub, dict) else {})
        path = f"{prefix}{name}"
        row = {"path": path, "type": _type_of(sub), "required": name in required}
        enum = sub.get("enum") or (sub.get("items") or {}).get("enum")
        if enum:
            row["enum"] = enum
        desc = sub.get("description")
        desc = desc.strip() if isinstance(desc, str) else ""
        if desc:
            row["description"] = re.sub(r"\s+", " ", desc)
        rows.append(row)
        if "properties" in sub or "allOf" in sub:
            rows += flatten(sub, path + ".", depth + 1, max_depth)
        elif sub.get("type") == "array" and isinstance(sub.get("items"), dict):
            rows += flatten(sub["items"], path + "[].", depth + 1, max_depth)
    return rows


def param_type(p: Dict[str, Any]) -> str:
    if p.get("in") == "body":
        ref = (p.get("schema") or {}).get("$ref", "")
        return ref.split("/")[-1] if ref else _type_of(p.get("schema") or {})
    if "type" in p:
        return str(p["type"])
    if "schema" in p:
        return _type_of(p["schema"])
    for key in ("anyOf", "oneOf"):
        if key in p:
            return _type_of(p)
    return "string"


def find_operation(spec: Dict[str, Any], method: str, path: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    method = method.lower()
    path = "/" + path.lstrip("/")  # Copilot CLI refuses an argument that looks like an absolute file path
    paths = spec.get("paths", {})
    if path in paths and method in paths[path]:
        return path, paths[path][method]
    for template, ops in paths.items():
        rx = "^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(template)) + "$"
        if re.match(rx, path) and method in ops:
            return template, ops[method]
    return None


def op_notes(tag: str, method: str, template: str) -> str:
    """The hand-written note for one operation from references/tags/_notes, or ''."""
    fname = NOTES_DIR / (re.sub(r"_+", "_", re.sub(r"[^A-Za-z0-9]+", "_", tag)).strip("_") + ".md")
    if not fname.exists():
        return ""
    key = f"<!-- op: {method.upper()} {template} -->"
    text = fname.read_text(encoding="utf-8")
    if key not in text:
        return ""
    after = text.split(key, 1)[1]
    return re.split(r"<!-- (?:op|tag): ", after, maxsplit=1)[0].strip()


def describe(method: str, path: str, spec_path: str = str(SPEC)) -> Dict[str, Any]:
    spec = load_spec(spec_path)
    hit = find_operation(spec, method, path)
    if not hit:
        raise KeyError(f"{method.upper()} {path} is not in the bundled swagger")
    template, op = hit
    tag = (op.get("tags") or ["untagged"])[0]
    params, body = [], []
    for p in op.get("parameters", []):
        if p.get("in") == "body":
            body = flatten(resolve(spec, p.get("schema") or {}))
            continue
        row = {"name": p["name"], "in": p["in"], "type": param_type(p), "required": bool(p.get("required"))}
        if p.get("enum"):
            row["enum"] = p["enum"]
        if p.get("description"):
            row["description"] = re.sub(r"\s+", " ", p["description"]).strip()
        params.append(row)
    return {
        "method": method.upper(),
        "path": template,
        "tag": tag,
        "summary": op.get("summary", ""),
        "deprecated": bool(op.get("deprecated")),
        "consumes": op.get("consumes") or [],
        "permissions": op.get("x-s1-required-permissions") or [],
        "optionalPermissions": op.get("x-s1-optional-permissions") or [],
        "parameters": params,
        "body": body,
        "notes": op_notes(tag, method, template),
    }


def render(d: Dict[str, Any]) -> str:
    out = [f"{d['method']} {d['path']}  [{d['tag']}]", d["summary"]]
    if d["deprecated"]:
        out.append("DEPRECATED")
    if d["permissions"]:
        out.append("Required permissions: " + ", ".join(d["permissions"]))
    if d["consumes"] and d["consumes"] != ["application/json"]:
        out.append("Content-Type: " + ", ".join(d["consumes"]))
    if d["parameters"]:
        out.append("\nParameters:")
        for p in d["parameters"]:
            extra = f" enum={','.join(map(str, p['enum']))}" if p.get("enum") else ""
            out.append(f"  {p['name']} [{p['in']}, {p['type']}]{' required' if p['required'] else ''}{extra}")
    if d["body"]:
        out.append("\nBody fields:")
        for f in d["body"]:
            extra = f" enum={','.join(map(str, f['enum']))}" if f.get("enum") else ""
            out.append(f"  {f['path']} ({f['type']}){' required' if f['required'] else ''}{extra}")
    if d["notes"]:
        out.append("\nNotes:\n" + d["notes"])
    return "\n".join(out)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("method", choices=[m.upper() for m in METHODS] + list(METHODS))
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--spec", default=str(SPEC), help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    try:
        d = describe(a.method, a.path, a.spec)
    except KeyError as exc:
        print(exc.args[0], file=sys.stderr)
        return 2
    print(json.dumps(d, indent=2) if a.json else render(d))
    return 0


if __name__ == "__main__":
    sys.exit(main())
