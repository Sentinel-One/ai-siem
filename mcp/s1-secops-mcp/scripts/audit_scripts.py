#!/usr/bin/env python3
"""Classify every skill script by what it needs, from its source alone (no execution).

For each script in a skill folder at the repository root (tests and evals excluded) this walks its imports,
following sibling modules in the same folder, and reports:

  net      network or credential access (socket, requests, urllib.request, keyring, ...)
  proc     starts other processes (subprocess, os.system, os.exec*, multiprocessing, ...)
  native   loads native code (ctypes)
  docs     needs a document or chart library (python-docx, python-pptx, matplotlib, ...)
  thirdparty  any other non-stdlib import that is not wrapped in try/except ImportError

Usage:
  audit_scripts.py                    print the table
  audit_scripts.py --json             machine-readable
  audit_scripts.py --write-allowlist  regenerate script-allowlist.json
  audit_scripts.py --check-allowlist  exit 1 if the allowlist is out of date (used by npm test)

The allowlist holds every runnable script (one with a __main__ block) that needs no network,
no native code, no document or chart library and no other program, plus the reviewed
exceptions in SIBLING_CHILDREN. Scripts that need a document library run on the user's own machine.
"""
import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent   # s1-secops-mcp
import os
# The skill folders: S1_SKILLS_DIR when set, else the repository root (one folder per skill) or,
# in the ai-siem layout, plugins/s1-secops-skills/skills.
VENDOR = next((d for d in ([Path(os.environ["S1_SKILLS_DIR"])] if os.environ.get("S1_SKILLS_DIR") else [])
               + [ROOT.parent, ROOT.parent.parent / "plugins" / "s1-secops-skills" / "skills"]
               if (d / "powerquery" / "SKILL.md").is_file()), ROOT.parent)

NET = {"socket", "requests", "httpx", "aiohttp", "ssl", "smtplib", "ftplib", "keyring",
       "websocket", "websockets", "urllib3", "http.client", "urllib.request", "xmlrpc.client",
       "s1_keystore", "s1_client", "sdl_client"}
PROC = {"subprocess", "multiprocessing", "pty", "pexpect", "concurrent.futures.process"}
NATIVE = {"ctypes", "cffi"}
DOCS = {"docx", "pptx", "matplotlib", "numpy", "reportlab", "PIL", "weasyprint", "fpdf", "openpyxl"}
PROC_CALLS = {"system", "popen", "execv", "execve", "execl", "execlp", "execvp", "execvpe",
              "spawnv", "spawnl", "posix_spawn", "posix_spawnp", "fork", "forkpty", "startfile"}
STDLIB = set(sys.stdlib_module_names)


def guarded(node, parents):
    """True when an import sits in a try whose handler catches ImportError (an optional import)."""
    p = parents.get(node)
    while p is not None:
        if isinstance(p, ast.Try):
            for h in p.handlers:
                names = []
                if h.type is None:
                    return True
                for t in (h.type.elts if isinstance(h.type, ast.Tuple) else [h.type]):
                    if isinstance(t, ast.Name):
                        names.append(t.id)
                if {"ImportError", "ModuleNotFoundError", "Exception"} & set(names):
                    return True
        p = parents.get(p)
    return False


def scan_file(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    parents = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            parents[c] = n
    imports, optional, calls = set(), set(), set()
    for n in ast.walk(tree):
        names = []
        if isinstance(n, ast.Import):
            names = [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            names = [n.module] + [f"{n.module}.{a.name}" for a in n.names]
        for name in names:
            (optional if guarded(n, parents) else imports).add(name)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name):
            if n.func.value.id == "os" and n.func.attr in PROC_CALLS:
                calls.add(f"os.{n.func.attr}")
        if isinstance(n, ast.ImportFrom) and n.module in ("os", "posix", "nt", "pty"):
            calls.update(f"os.{a.name}" for a in n.names if a.name in PROC_CALLS or a.name == "*")
        if isinstance(n, ast.Import):
            calls.update(f"os (as {a.asname})" for a in n.names if a.name == "os" and a.asname)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("__import__", "exec", "eval", "compile"):
            calls.add(n.func.id)
        if isinstance(n, ast.Attribute) and n.attr == "import_module":
            calls.add("importlib.import_module")
    return imports, optional, calls


_INDEX = None


def module_index():
    global _INDEX
    if _INDEX is None:
        found = {}
        for _, p in scripts():
            found.setdefault(p.stem, []).append(p)
        _INDEX = {k: v[0] for k, v in found.items() if len(v) == 1}
    return _INDEX


def closure(path, seen=None):
    """Imports of a script plus those of the sibling modules it imports."""
    seen = seen or set()
    if path in seen:
        return set(), set(), set(), set()
    seen.add(path)
    imports, optional, calls = scan_file(path)
    local = set()
    for name in list(imports | optional):
        sib = path.parent / (name.split(".")[0] + ".py")
        if not sib.exists():
            # Some scripts add another skill's folder to sys.path (threat-hunter uses the
            # sdl-solutions postmortem modules). Follow a module that exists exactly once.
            sib = module_index().get(name.split(".")[0], sib)
        if sib.exists() and sib != path:
            local.add(sib.name)
            i2, o2, c2, l2 = closure(sib, seen)
            imports |= i2; optional |= o2; calls |= c2; local |= l2
    return imports, optional, calls, local


def flags_for(imports, optional, calls, local_names):
    def hit(group, names):
        return sorted(n for n in names if n in group or n.split(".")[0] in group)
    top = {n.split(".")[0] for n in imports}
    local_mods = {l[:-3] for l in local_names}
    third = sorted(t for t in top if t not in STDLIB and t not in local_mods and t not in DOCS
                   and t not in NET and t not in PROC and t not in NATIVE)
    return {
        "net": hit(NET, imports | optional),
        "proc": hit(PROC, imports) + sorted(c for c in calls if c.startswith("os.")),
        "native": hit(NATIVE, imports),
        "docs": hit(DOCS, imports | optional),
        "dynamic": sorted(c for c in calls if not c.startswith("os.")),
        "thirdparty": third,
        "optional": sorted({o.split(".")[0] for o in optional} - STDLIB - local_mods),
        "local": sorted(local_names),
    }


def scripts():
    skills = sorted(d.name for d in VENDOR.iterdir() if (d / "SKILL.md").is_file())
    for skill in skills:
        for p in sorted((VENDOR / skill).glob("**/*.py")):
            rel = p.relative_to(VENDOR)
            if any(x in ("tests", "evals", "__pycache__") for x in rel.parts):
                continue
            yield rel, p


def audit():
    out = {}
    for rel, p in scripts():
        imports, optional, calls, local = closure(p)
        out[str(rel)] = flags_for(imports, optional, calls, local)
    return out


# Reviewed by hand: these start another skill script with the same interpreter
# (hunt_eval.py runs storyline_case.py). The sandbox lets a script start only an
# allowlisted script, through the sandbox itself, so the child is held to the same rules.
SIBLING_CHILDREN = {
    "threat-hunter/scripts/hunt_eval.py",
    "threat-hunter/scripts/hunt_state.py",
    "threat-hunter/scripts/hunt_report.py",
    "threat-hunter/scripts/dfir_select.py",
}
ALLOWLIST = ROOT / "script-allowlist.json"


def script_id(rel):
    """detection-lab/scripts/dl_plan.py -> detection-lab/dl_plan.py"""
    parts = list(Path(rel).parts)
    if len(parts) > 2 and parts[1] == "scripts":
        del parts[1]
    return "/".join(parts)


def summary(path):
    try:
        doc = ast.get_docstring(ast.parse(path.read_text(encoding="utf-8"))) or ""
    except SyntaxError:
        return ""
    for para in doc.strip().split("\n\n"):
        line = " ".join(para.split())
        if line and not line.lower().startswith("usage"):
            return line[:240]
    return ""


def is_runnable(path):
    return "__name__" in path.read_text(encoding="utf-8") and "__main__" in path.read_text(encoding="utf-8")


def allowlist(result):
    entries = []
    for rel, v in result.items():
        path = VENDOR / rel
        if not is_runnable(path) or v["net"] or v["native"] or v["dynamic"] or v["thirdparty"] or v["docs"]:
            continue
        if v["proc"] and rel not in SIBLING_CHILDREN:
            continue
        if rel.startswith("sdl-solutions/assets/"):
            continue
        entries.append({
            "id": script_id(rel),
            "path": rel,
            "summary": summary(path),
            "startsScripts": rel in SIBLING_CHILDREN,
        })
    return {"_comment": "Generated by s1-secops-mcp/scripts/audit_scripts.py --write-allowlist. Do not edit by hand.",
            "scripts": sorted(entries, key=lambda e: e["id"])}


if __name__ == "__main__":
    result = audit()
    if "--write-allowlist" in sys.argv or "--check-allowlist" in sys.argv:
        text = json.dumps(allowlist(result), indent=1, sort_keys=True) + "\n"
        if "--check-allowlist" in sys.argv:
            current = ALLOWLIST.read_text(encoding="utf-8") if ALLOWLIST.exists() else ""
            if current != text:
                sys.exit("script-allowlist.json is out of date: run scripts/audit_scripts.py --write-allowlist")
            print(f"Script allowlist is current: {len(json.loads(text)['scripts'])} scripts.")
        else:
            ALLOWLIST.write_text(text, encoding="utf-8")
            print(f"Wrote {ALLOWLIST.relative_to(ROOT)}: {len(json.loads(text)['scripts'])} scripts.")
        sys.exit(0)
    if "--json" in sys.argv:
        json.dump(result, sys.stdout, indent=1, sort_keys=True)
        sys.stdout.write("\n")
    else:
        for k, v in result.items():
            tags = [f"{t}:{','.join(v[t])}" for t in ("net", "proc", "native", "docs", "dynamic", "thirdparty") if v[t]]
            print(f"{'OFFLINE' if not any(v[t] for t in ('net', 'proc', 'native')) else 'needs  '}  {k}  {' '.join(tags)}")
