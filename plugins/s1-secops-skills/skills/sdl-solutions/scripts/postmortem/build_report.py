#!/usr/bin/env python3
"""Publish guarded, customer-authored incident reports from local evidence.

Case: run inside a case or pass --case-dir DIR. Supply report/src/body.md,
analysis/report/<host>.md (analysis/customer is also supported) and the annexes
in report/src. Generate annex_queries.md with gen_query_annex.py first.

Standalone: --standalone-md FILE --org ORG --title TITLE --output-dir DIR.
An adjacent or enclosing case.json supplies report defaults.
Use --case-dir to select another case explicitly. The default destination is
deliverables/ beside the case or source. Open the self-contained HTML offline
and print or save as PDF in the browser. --markdown-only publishes just Markdown.
Case builds also refresh storyline_report.md unless report.stable_md is false.
"""

import argparse
import base64
from contextlib import contextmanager
from datetime import date
import hashlib
import html
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
from string import punctuation
import sys
from tempfile import TemporaryDirectory
import unicodedata
from urllib.parse import urlsplit


ASSETS = Path(__file__).resolve().parents[2] / "assets" / "postmortem"
NOTICE = "This independent report was authored by the customer. SentinelOne did not issue or endorse it."
CREDIT = r"(?:prepared|issued|authored|published|endorsed|reviewed|approved)"
CLAIMS = re.compile(
    r"\bofficial\s+sentinelone\s+(?:(?:incident|investigation|post.mortem|storyline)\s+)*report\b"
    r"|\bsentinelone\s+solutions\s+engineering\b"
    rf"|\b{CREDIT}\s+by(?:\s*:\s*|\s+)(?:the\s+)?sentinelone\b"
    rf"|\b{CREDIT}\s+by\s+[\w '-]{{1,60}},\s*sentinelone\b(?=\s*(?:[.,)]|$))"
    r"|^\s*#{1,6}\s+sentinelone\s+(?:(?:incident|investigation|post.mortem|storyline)\s+)*report\b", re.I | re.M)
NEGATED = re.compile(
    r"\b(?:not|never|neither)\s+(?:an?\s+official\s+sentinelone\s+(?:incident\s+)?report"
    rf"|{CREDIT}(?:(?:,\s*(?:(?:and|or|nor)\s+)?|\s+(?:or|and|nor)\s+){CREDIT})*\s+by\s+sentinelone)\b", re.I)
BRAND_COLORS = re.compile(r"(?<![0-9a-f])(?:6b0aea|0b0c1b|39f0ba)(?![0-9a-f])", re.I)
BRAND_SPLIT = re.compile(r"sentinel[\s._-]*one", re.I)


def brand_fold(text):
    """Show the vendor name the way a reader sees it: compatibility forms and hidden characters removed."""
    text = unicodedata.normalize("NFKC", str(text))
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return BRAND_SPLIT.sub("SentinelOne", text)
PLACEHOLDER = re.compile(r"\b(?:TODO|TBD|XXX|lorem|FIXME)\b|\bAUTHOR\s*:|%%[^\n%]+%%", re.I)
BLAME = re.compile(r"\b(?:failed\s+to|should\s+have|negligen\w*|missed|mistakes?|fault\w*|"
                   r"blam\w*|careless\w*|oversights?|lapses?|neglect\w*|inexcusable|unacceptable)\b", re.I)
SLOTS = set("ACCENT ORGANIZATION TEAM TITLE SUBTITLE AUTHOR MARKING NON_ENDORSEMENT VERSION "
            "EDITION EDITION_CLASS KEYWORDS COVER BODY TOC SCRIPT_CSP".split())
SLOT = re.compile(r"%%([A-Z_]+)%%")
CSP_TEMPLATE = "default-src 'none'; style-src 'unsafe-inline'; script-src %%SCRIPT_CSP%%; img-src data:;"
CSP = CSP_TEMPLATE


def safe_link(url):
    """Return a navigable HTTP(S) URL or local fragment. Never resolve or fetch it."""
    url = html.unescape(url)
    if not url or re.search(r'[\s\x00-\x1f\x7f\\<>"]', url):
        return None
    if url.startswith("#") and len(url) > 1:
        return url
    if re.match(r"https?://", url, re.I):
        try:
            if urlsplit(url).hostname:
                return url
        except ValueError:
            pass
    return None


def check_css(css):
    # CSS escapes, comments and protocol-relative URLs must not conceal a remote dependency.
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    def unescape(match):
        if not match[1]:
            return match[2]
        value = int(match[1], 16)
        return chr(value) if 0 < value <= 0x10ffff else "\ufffd"
    css = re.sub(r"\\([0-9a-fA-F]{1,6})\s?|\\(.)", unescape, css)
    if re.search(r"@import\b", css, re.I):
        raise ValueError("template: external resources and CSS imports are forbidden")
    for match in re.finditer(r"""url\s*\(\s*['"]?([^)'"]*)""", css, re.I):
        if not match[1].strip().lower().startswith(("data:", "#")):
            raise ValueError("template: external or file-backed CSS resource")


class TemplateAudit(HTMLParser):
    """Validate local overrides before substituting any case-controlled values."""
    def __init__(self):
        super().__init__()
        self.section = ""
        self.in_head = False
        self.policies = []
        self.active_before_policy = False
        self.ids = set()
        self.slots = set()
        self.scripts = []
        self._script_buf = None

    def handle_starttag(self, tag, attrs):
        for attr, raw in attrs:
            value = raw or ""
            if "%%" in attr:
                raise ValueError("template: unsafe slot in attribute name")
            if attr == "id":
                self.ids.add(value)
            if attr == "style":
                check_css(value)
            if attr in {"src", "href", "srcset", "poster", "data", "action", "formaction", "srcdoc",
                        "background", "ping", "xlink:href"}:
                navigation = tag == "a" and attr == "href" and safe_link(value)
                embedded = tag == "img" and attr == "src" and value.lower().startswith("data:image/")
                if not (navigation or embedded):
                    raise ValueError(f"template: external or file-backed resource in {tag}.{attr}")
            for slot in SLOT.findall(value):
                # Case strings may only enter quoted text attributes. Generated markup
                # (BODY, TOC, COVER) is confined to element content.
                quoted = re.search(rf"""\s{re.escape(attr)}\s*=\s*(?:"[^"]*%%{slot}%%[^"]*"|'[^']*%%{slot}%%[^']*')""",
                                   self.get_starttag_text(), re.I)
                permitted = (tag == "meta" and attr == "content"
                             and slot in {"AUTHOR", "KEYWORDS", "TITLE", "SUBTITLE", "SCRIPT_CSP"}
                             or attr == "class" and slot == "EDITION_CLASS")
                if slot == "SCRIPT_CSP":
                    fields = dict(attrs)
                    permitted = (tag == "meta" and attr == "content"
                                 and (fields.get("http-equiv") or "").casefold() == "content-security-policy")
                if not (permitted and quoted):
                    raise ValueError(f"template: unsafe attribute context for {slot}")
                self.slots.add(slot)
        if tag == "head":
            self.in_head = True
        if tag in {"style", "script", "title", "textarea"}:
            self.section = tag
        if tag == "script":
            self._script_buf = []
        if tag in {"style", "script"} and not self.policies:
            self.active_before_policy = True
        if tag == "meta":
            fields = dict(attrs)
            directive = (fields.get("http-equiv") or "").casefold()
            if directive == "refresh":
                raise ValueError("template: automatic navigation is forbidden")
            if directive == "content-security-policy" and self.in_head:
                self.policies.append(fields.get("content"))

    def handle_endtag(self, tag):
        if tag == "script" and self._script_buf is not None:
            self.scripts.append("".join(self._script_buf))
            self._script_buf = None
        if tag == self.section:
            self.section = ""
        if tag == "head":
            self.in_head = False

    def handle_data(self, data):
        slots = set(SLOT.findall(data))
        if self.section == "style":
            check_css(data)
            if slots - {"ACCENT"}:
                raise ValueError("template: unsafe CSS slot")
        if self.section == "script":
            if slots or re.search(r"https?://", data, re.I):
                raise ValueError("template: dynamic slots and external URLs are forbidden in scripts")
            if self._script_buf is not None:
                self._script_buf.append(data)
        if "SCRIPT_CSP" in slots:
            raise ValueError("template: SCRIPT_CSP is only permitted in Content-Security-Policy")
        if self.section in {"title", "textarea"} and slots & {"BODY", "TOC", "COVER"}:
            raise ValueError("template: markup slot in a text-only element")
        self.slots.update(slots)


def script_csp(scripts):
    """Compute a strict hash-based CSP script-src directive from the template's bundled scripts."""
    hashes = ["'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii") + "'"
              for body in scripts if body]
    return " ".join(hashes) if hashes else "'none'"


def audit_template(template, complete=False):
    audit = TemplateAudit()
    audit.feed(template)
    audit.close()
    if complete:
        if audit.policies != [CSP_TEMPLATE] or audit.active_before_policy:
            raise ValueError("template: missing or altered offline Content-Security-Policy")
        missing = SLOTS - audit.slots
        if missing:
            raise ValueError("Template missing field(s): " + ", ".join(sorted(missing)))
    return audit


def load_case(start, required=True, explicit=False):
    start = start.resolve()
    for folder in (start,) if explicit else (start, *start.parents):
        path = folder / "case.json"
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("case.json must contain an object")
            return folder, data
    if required:
        raise ValueError("No case.json found. Use --case-dir DIR or --standalone-md FILE.")
    return start, {}


def strings(value, field):
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise ValueError(f"{field} must be a list of nonempty strings")
    return value


def literal_markdown(text):
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", " ".join(str(text).split()))


def check_guards(text, *, metadata=None, template=None, source="report"):
    """Raise ValueError on a publication blocker. Return non-blocking REVIEW messages.

    Blockers are vendor authorship or endorsement claims, vendor identity in the
    customer's authorship fields, vendor brand colors and unfinished placeholders.
    Customer data (names, hosts, accounts, paths) is published as collected.
    Diagnostics identify the source and category without echoing report text.
    """
    checks = [(PLACEHOLDER, "unfinished placeholder")]

    def inspect(value, location):
        # Check literal evidence as well as the visible spelling of escaped Markdown.
        plain = html.unescape(value)
        plain = re.sub(r"\\([_*`\[\]#])", r"\1", plain)
        for pattern, label in checks:
            hit = pattern.search(plain)
            if hit:
                line = plain.count("\n", 0, hit.start()) + 1
                raise ValueError(f"{location}, line {line}: {label}")
        visible = brand_fold(re.sub(r"(?:\*\*|__|`+|</?[a-z][^>\n]*>)", "", plain, flags=re.I))
        if CLAIMS.search(NEGATED.sub("", visible)):
            raise ValueError(f"{location}: vendor authorship or endorsement claim")
        words = dict.fromkeys(match.group().casefold() for match in BLAME.finditer(plain))
        return [f"REVIEW {location}: wording to review ({', '.join(words)})"] if words else []

    warnings = inspect(text, source)
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise ValueError("report metadata must be an object")
        for field in ("organization", "team", "author", "author_title", "prepared_by", "title"):
            if "sentinelone" in brand_fold(metadata.get(field, "")).casefold():
                raise ValueError(f"report.{field}: vendor identity in customer authorship or title")
        if re.match(r"sentinelone(?:[_ .-]|$)", brand_fold(metadata.get("stem", "")).strip(), re.I):
            raise ValueError("report.stem: vendor-prefixed document name")
        if BRAND_COLORS.search(str(metadata.get("accent_color", ""))):
            raise ValueError("report.accent_color: vendor brand color")
        for key in ("organization", "team", "author", "author_title", "prepared_by", "title", "subtitle",
                    "prepared_for", "scope_line", "classification", "version", "stem", "non_endorsement"):
            if metadata.get(key) is not None:
                warnings.extend(inspect(str(metadata[key]), "report." + key))
        for keyword in strings(metadata.get("keywords", []), "report.keywords"):
            warnings.extend(inspect(keyword, "report.keywords"))
    if template is not None:
        if BRAND_COLORS.search(template):
            raise ValueError("template: vendor brand color")
        # Vendor names in fixed cover/header/footer furniture would attribute the
        # publication to the vendor. Product references belong in the report text.
        furniture = brand_fold(template + "\n" + plain_text(template))
        if "sentinelone" in NEGATED.sub("", furniture.replace(NOTICE, "")).casefold():
            raise ValueError("template: vendor authorship in page furniture")
        audit_template(template)
        static = SLOT.sub(lambda m: "" if m[1] in SLOTS else m[0], template)
        warnings.extend(inspect(static, "template"))
    return warnings


def inside(base, relative):
    path = (base / relative).resolve()
    if Path(relative).is_absolute() or "\\" in relative or not path.is_relative_to(base.resolve()):
        raise ValueError("Source file must be inside its report input folder")
    return path


def subsection(text, title, level):
    """Nest source headings without changing hash-prefixed lines in fenced evidence."""
    lines = text.splitlines(keepends=True)
    headings = {}
    fence = ""
    for i, line in enumerate(lines):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line.rstrip("\r\n"))
        if marker:
            if not fence:
                fence = marker[1]
            elif marker[1].startswith(fence) and not marker[2].strip():
                fence = ""
        elif not fence:
            heading = re.match(r"^(#{1,6})[ \t]+(.+)", line)
            if heading:
                headings[i] = len(heading[1])
                if heading[2].strip().casefold() == title.casefold() and not "".join(lines[:i]).strip():
                    lines[i] = ""
                    del headings[i]
    if headings:
        offset = level + 1 - min(headings.values())
        for i, depth in headings.items():
            lines[i] = "#" * min(6, depth + offset) + lines[i][depth:]
    return "#" * level + " " + literal_markdown(title) + "\n\n" + "".join(lines).strip("\r\n")


def read_source(path, allow_missing, description):
    if path.is_file():
        text = path.read_text(encoding="utf-8-sig")
        if text.strip():
            return text
    if not allow_missing:
        raise ValueError(f"Missing or empty {description}: {path}")
    print(f"REVIEW missing or empty {description}: {path}", file=sys.stderr)
    return f"No {description} was supplied for this report."


def assemble_case(root, case, report, allow_missing):
    src = root / "report/src"
    body = read_source(inside(src, "body.md"), False, "report body")
    sections = [body.rstrip("\r\n")]
    hosts = report.get("annex_a_hosts")
    if hosts is None:
        hosts = list(dict.fromkeys([*case.get("host_names", []), *case.get("hosts", {})]))
    hosts = strings(hosts, "annex_a_hosts")
    if hosts:
        # A non-endpoint case has no host storylines, so it has no Annex A.
        sections.append("# Annex A. Host storylines")
    for host in hosts:
        if host in {".", ".."} or "/" in host or "\\" in host:
            raise ValueError("Invalid storyline host name")
        path = inside(root / "analysis/report", host + ".md")
        if not path.is_file():
            path = inside(root / "analysis/customer", host + ".md")
        sections.append(subsection(read_source(path, allow_missing, "host storyline"), host, 2))
    if not hosts:
        sections.append("No hosts were selected for individual storylines.")
    annexes = report.get("annexes", [])
    if not isinstance(annexes, list):
        raise ValueError("report.annexes must be a list of title/file objects")
    queries = []
    for entry in annexes:
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) and entry[k].strip()
                                                    for k in ("title", "file")):
            raise ValueError("Each annex requires a title and a relative file name")
        title, path = entry["title"], inside(src, entry["file"])
        if path.name == "annex_queries.md" or re.match(r"Annex\s+Q\b", title, re.I):
            queries.append((title, path))
        else:
            sections.append(subsection(read_source(path, allow_missing, "annex"), title, 1))
    if not queries:
        queries.append(("Annex Q. Query appendix", inside(src, "annex_queries.md")))
    for title, path in queries:
        sections.append(subsection(read_source(path, allow_missing, "query appendix"), title, 1))
    return "\n\n".join(sections) + "\n"


def settings(args, case):
    report = case.get("report") or {}
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    result = {k: case[k] for k in ("organization", "team") if k in case}
    result.update(report)
    for key in ("organization", "team", "title", "subtitle", "author", "author_title", "prepared_for",
                "version", "classification", "date_iso", "accent_color", "scope_line", "non_endorsement", "release"):
        if getattr(args, key) is not None:
            result[key] = getattr(args, key)
    if not result.get("organization"):
        raise ValueError("Supply the customer organization with --org or case.json organization")
    defaults = dict(team="Incident Response", title="Incident storyline and post-mortem", subtitle="",
                    version="0.1", date_iso=date.today().isoformat(), release=False, stable_md=True,
                    accent_color="#1D4ED8", classification="Confidential", scope_line="", author_title="",
                    prepared_for=result["organization"], keywords=["incident investigation", "post-mortem"])
    for key, value in defaults.items():
        result.setdefault(key, value)
    result["author"] = result.get("author") or result.get("prepared_by") or result["team"]
    for key in ("organization", "team", "title", "author", "classification"):
        if not isinstance(result[key], str) or not result[key].strip():
            raise ValueError(f"report.{key} must be a nonempty string")
    for key in ("subtitle", "author_title", "prepared_for", "scope_line", "non_endorsement"):
        if result.get(key) is None:
            result[key] = ""
        if not isinstance(result[key], str):
            raise ValueError(f"report.{key} must be text")
    extra = result["non_endorsement"].strip()
    # Preserve a complete customer notice; keep provenance explicit when the
    # supplied text only adds a local handling or distribution instruction.
    independent = re.search(r"\bindependent(?:ly)?\b|\bcustomer[- ]authored\b", extra, re.I)
    customer = "customer" in extra.casefold() or result["organization"].casefold() in extra.casefold()
    disclaims_issuance = any(re.search(r"\b(official|issued|prepared|published|authored)\b", m[0], re.I)
                             for m in NEGATED.finditer(extra))
    if NOTICE in extra or (independent and customer and disclaims_issuance):
        result["non_endorsement"] = extra
    else:
        result["non_endorsement"] = " ".join(filter(None, (NOTICE, extra)))
    result["date_iso"] = date.fromisoformat(str(result["date_iso"])).isoformat()
    result["version"] = str(result["version"])
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", result["version"]):
        raise ValueError("report.version must be safe to use in a filename")
    if not isinstance(result["accent_color"], str) or not re.fullmatch(r"#[0-9A-Fa-f]{6}", result["accent_color"]):
        raise ValueError("report.accent_color must be a six-digit hex color such as #1D4ED8")
    if not all(isinstance(result[key], bool) for key in ("release", "stable_md")):
        raise ValueError("report.release and report.stable_md must be JSON booleans")
    return result


def document_control(report, build_id):
    author = ", ".join(filter(None, (report["author"], report["author_title"])))
    edition = "Release" if report["release"] else "Draft for review"
    return [("Prepared for", report["prepared_for"]), ("Prepared by", author),
            ("Version", f"{report['version']} · {edition}" + ("" if report["release"] else f" · Build {build_id}")),
            ("Report date", report["date_iso"]), ("Scope", report["scope_line"])]


def markdown_document(report, cover, body):
    lines = ["# " + literal_markdown(report["title"]), "", literal_markdown(report["subtitle"]), "",
             literal_markdown(report["organization"]) + " · " + literal_markdown(report["team"]), "",
             "| Document control | Details |", "|---|---|"]
    for key, value in [*cover, ("Classification", report["classification"])]:
        if value:
            lines.append(f"| {key} | {literal_markdown(value)} |")
    return "\n".join([*lines, "", literal_markdown(report["non_endorsement"]), "", "---", "", body])


INLINE_START = re.compile(r"\\.|`+|!?\[|\*{1,3}|_{1,3}")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
HEADING = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*)|$)")
RULE = re.compile(r"^ {0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$")
ITEM = re.compile(r"^( {0,3})([-+*]|\d{1,9}[.)])([ \t]+)(.*)$")
QUOTE = re.compile(r"^ {0,3}>[ \t]?(.*)$")
PILLS = {"observed": "observed", "inferred": "inferred", "unobserved": "unobserved",
         "attacker": "attacker", "responder": "responder", "customer responder": "responder",
         "system/app": "system", "system/application": "system", "system": "system", "application": "system",
         "unknown": "neutral", "0 rows / empty": "neutral",
         "error": "danger", "failed": "danger", "partial": "warning", "truncated": "warning"}


def plain_text(rendered):
    # Only strip elements emitted by this renderer. Source HTML is still escaped at this point.
    return html.unescape(re.sub(r"<[^>]*>", "", rendered))


def pill(rendered):
    category = PILLS.get(plain_text(rendered).strip().rstrip(":").casefold())
    return f'<span class="pill {category}">{rendered}</span>' if category else rendered


def bracket_pairs(text):
    """Index balanced link labels and destinations in a single pass."""
    stacks = {"[": [], "(": []}
    closing = {"]": "[", ")": "("}
    pairs = {}
    for match in re.finditer(r"\\. | \[ | \] | \( | \)", text, re.X):
        char = match[0]
        if char in stacks:
            stacks[char].append(match.start())
        elif char in closing and stacks[closing[char]]:
            pairs[stacks[closing[char]].pop()] = match.start()
    return pairs


def emphasis_end(text, pos, token):
    width = len(token)
    ticks = ""
    for match in re.compile(r"\\.|`+|" + re.escape(token[0]) + "+").finditer(text, pos):
        run = match[0]
        if run.startswith("`") and (not ticks or ticks == run):
            ticks = "" if ticks else run
        if ticks or run[0] != token[0] or text[match.start() - 1].isspace():
            continue
        if len(run) < width or (len(run) == 2 and width == 1):
            continue
        if token[0] == "_" and text[match.end():match.end() + 1].isalnum():
            continue
        # Adjacent closing delimiters can close an inner span and then this one.
        return match.end() - width
    return -1


def inline(text, depth=0, allow_links=True):
    """Render recognized inline spans from source; never re-parse generated HTML."""
    if depth > 24:
        return html.escape(text)
    pairs = bracket_pairs(text) if "](" in text else {}
    result = []
    pos = 0
    while match := INLINE_START.search(text, pos):
        result.append(html.escape(text[pos:match.start()]))
        token, pos = match[0], match.end()
        if token[0] == "\\":
            result.append(html.escape(token[1:] if token[1:] in punctuation else token))
            continue
        if token.startswith("`"):
            close = re.search(r"(?<!`)" + token + r"(?!`)", text[pos:])
            if close:
                value = text[pos:pos + close.start()].replace("\n", " ")
                if value.startswith(" ") and value.endswith(" ") and value.strip():
                    value = value[1:-1]
                result.append("<code>" + html.escape(value) + "</code>")
                pos += close.end()
                continue
        elif token.endswith("["):
            label_end = pairs.get(pos - 1, -1)
            if label_end >= pos and text[label_end + 1:label_end + 2] == "(":
                end = pairs.get(label_end + 1, -1)
                if end > label_end:
                    label = inline(text[pos:label_end], depth + 1, allow_links=False)
                    url = text[label_end + 2:end].strip()
                    if url.startswith("<") and url.endswith(">"):
                        url = url[1:-1]
                    href = safe_link(url)
                    if token == "[" and allow_links and href:
                        label = f'<a href="{html.escape(href, quote=True)}">{label}</a>'
                    result.append(label)
                    pos = end + 1
                    continue
        else:
            before = text[match.start() - 1:match.start()] if match.start() else ""
            if pos < len(text) and not text[pos].isspace() and not (token[0] == "_" and before.isalnum()):
                end = emphasis_end(text, pos, token)
                if end > pos:
                    inner = inline(text[pos:end], depth + 1, allow_links)
                    if len(token) >= 2:
                        inner = "<strong>" + pill(inner) + "</strong>"
                    if len(token) != 2:
                        inner = "<em>" + inner + "</em>"
                    result.append(inner)
                    pos = end + len(token)
                    continue
        result.append(html.escape(token))
    result.append(html.escape(text[pos:]))
    return "".join(result)


def table_cells(line):
    """Split pipes outside code spans; an escaped pipe is cell content."""
    line = line.strip()
    cells, current, ticks = [], [], ""
    for chunk in re.findall(r"\\.|`+|\||[^\\`|]+|.", line):
        if chunk == "|" and not ticks:
            cells.append("".join(current).strip())
            current = []
        else:
            if chunk.startswith("`") and (not ticks or ticks == chunk):
                ticks = "" if ticks else chunk
            current.append("|" if chunk == r"\|" else chunk)
    cells.append("".join(current).strip())
    if line.startswith("|"):
        cells = cells[1:]
    if line.endswith("|") and cells and cells[-1] == "":
        cells.pop()
    return cells


def table_alignment(lines, i):
    if i + 1 >= len(lines) or "|" not in lines[i]:
        return []
    rules = table_cells(lines[i + 1])
    if len(rules) != len(table_cells(lines[i])) or not all(re.fullmatch(r":?-+:?", cell) for cell in rules):
        return []
    return ["center" if rule.startswith(":") and rule.endswith(":") else
            "right" if rule.endswith(":") else "left" for rule in rules]


class MarkdownRenderer:
    def __init__(self, reserved_ids=()):
        self.ids = set(reserved_ids)
        self.toc = []
        self.chapter = self.section = 0
        self.annex = False

    def heading(self, match, outline):
        level = len(match[1])
        rendered = inline(re.sub(r"\s+#+\s*$", "", match[2] or "").strip())
        label = plain_text(rendered)
        slug = re.sub(r"[^\w-]+", "-", unicodedata.normalize("NFKC", label).casefold()).strip("-_") or "section"
        anchor = slug
        suffix = 2
        while anchor in self.ids:
            anchor = f"{slug}-{suffix}"
            suffix += 1
        self.ids.add(anchor)
        prefix = ""
        h_class = ""
        if outline:
            if re.match(r"^(?:annex\b|appendix\b|appendices\b|query appendix\b)", label, re.I):
                self.annex = True
                if level == 1:
                    h_class = ' class="annex-heading"'
            if not self.annex and level <= 2:
                if level == 1:
                    self.chapter += 1
                    self.section = 0
                    number = str(self.chapter)
                else:
                    self.chapter = max(self.chapter, 1)
                    self.section += 1
                    number = f"{self.chapter}.{self.section}"
                prefix = f'<span class="number">{number}</span> '
            self.toc.append(f'<li><a class="level-{level}" href="#{anchor}">{prefix}{html.escape(label)}</a></li>')
        return f'<h{level} id="{anchor}"{h_class}>{prefix}{rendered}</h{level}>'

    def code(self, lines, i, opener):
        end_fence = re.compile(r"^ {0,3}" + re.escape(opener[1][0]) + "{" + str(len(opener[1])) + r",}[ \t]*$")
        start = i + 1
        i = start
        while i < len(lines) and not end_fence.fullmatch(lines[i]):
            i += 1
        raw_code = "\n".join(lines[start:i])
        value = html.escape(raw_code)
        language = opener[2].strip().split()
        attr = ""
        badge = "Snippet"
        if language and re.fullmatch(r"[a-zA-Z0-9_+-]{1,40}", language[0]):
            lang = language[0]
            attr = f' class="language-{lang}"'
            lang_low = lang.lower()
            if lang_low in {"pq", "powerquery"} or (lang_low == "text" and "|" in raw_code and re.search(r"\|\s*(?:columns|group|filter|sort|limit)\b", raw_code)):
                badge = "PowerQuery"
            elif lang_low == "json" or (lang_low == "text" and raw_code.lstrip().startswith("{") and raw_code.rstrip().endswith("}")):
                badge = "Evidence JSON"
            elif lang_low in {"bash", "sh", "powershell", "cmd"}:
                badge = lang.upper()
            else:
                badge = "Excerpt"
        return (f'<div class="code-block"><div class="code-tools js-only">'
                f'<span class="code-label">{badge}</span>'
                '<button type="button" class="copy-button" aria-label="Copy code" aria-live="polite">Copy</button></div>'
                f'<pre><code{attr}>{value}</code></pre></div>'), min(i + 1, len(lines))

    def table(self, lines, i, align):
        def row(cells, tag):
            items = []
            for n, alignment in enumerate(align):
                value = inline(cells[n]) if n < len(cells) else ""
                scope = ' scope="col"' if tag == "th" else ""
                if tag == "td" and '<span class="pill ' not in value:
                    value = pill(value)
                items.append(f'<{tag}{scope} class="align-{alignment}">{value}</{tag}>')
            return "<tr>" + "".join(items) + "</tr>"
        parts = ['<div class="table-wrap"><table><thead>', row(table_cells(lines[i]), "th"), "</thead><tbody>"]
        i += 2
        while i < len(lines) and "|" in lines[i] and not self.block_start(lines[i]):
            parts.append(row(table_cells(lines[i]), "td"))
            i += 1
        parts.append("</tbody></table></div>")
        return "".join(parts), i

    @staticmethod
    def block_start(line):
        return FENCE.match(line) or HEADING.match(line) or RULE.match(line) or QUOTE.match(line) or ITEM.match(line)

    def listing(self, lines, i, first, depth):
        tag = "ol" if first[2][0].isdigit() else "ul"
        base = len(first[1])
        start = f' start="{int(first[2][:-1])}"' if tag == "ol" and int(first[2][:-1]) != 1 else ""
        parts = [f"<{tag}{start}>"]
        while i < len(lines):
            item = ITEM.match(lines[i])
            if not item or len(item[1]) != base or item[2][0].isdigit() != (tag == "ol"):
                break
            content = [item[4]]
            i += 1
            while i < len(lines):
                line = lines[i]
                indent = len(line) - len(line.lstrip(" \t"))
                if line.strip() and indent <= base:
                    if not content[-1].strip() or self.block_start(line) or table_alignment(lines, i):
                        break
                content.append(line[min(indent, item.start(4)):] if line.strip() else "")
                i += 1
            parts.append("<li>" + self.blocks(content, depth + 1) + "</li>")
        return "\n".join([*parts, f"</{tag}>"]), i

    def blocks(self, lines, depth=0):
        if depth > 32:
            return "<p>" + html.escape("\n".join(lines)) + "</p>"
        result = []
        i = 0
        while i < len(lines):
            line = lines[i]
            i += 1
            if not line.strip():
                continue
            if match := FENCE.match(line):
                block, i = self.code(lines, i - 1, match)
            elif match := HEADING.match(line):
                block = self.heading(match, outline=depth == 0)
            elif RULE.match(line):
                block = "<hr>"
            elif align := table_alignment(lines, i - 1):
                block, i = self.table(lines, i - 1, align)
            elif match := QUOTE.match(line):
                quoted = [match[1]]
                while i < len(lines) and (more := QUOTE.match(lines[i])):
                    quoted.append(more[1])
                    i += 1
                kind = re.match(r"(?:\*\*)?(Verdict|Assumption)\s*:", quoted[0], re.I)
                css = "callout" + (" " + kind[1].lower() if kind else "")
                block = f'<blockquote class="{css}">' + self.blocks(quoted, depth + 1) + "</blockquote>"
            elif match := ITEM.match(line):
                block, i = self.listing(lines, i - 1, match, depth)
            else:
                paragraph = [line]
                while i < len(lines) and lines[i].strip() and not self.block_start(lines[i]) and not table_alignment(lines, i):
                    paragraph.append(lines[i])
                    i += 1
                block = "<p>" + inline("\n".join(paragraph)) + "</p>"
            result.append(block)
        return "\n".join(result)


def report_prose(markup):
    """Check what a reader sees when a link or emphasis divides a guarded phrase."""
    markup = re.sub(r'<div class="code-tools[^"]*">.*?</div>|<span class="number">[\d.]+</span> ', "", markup)
    markup = re.sub(r'<h([1-6]) id="[^"]*"[^>]*>', lambda m: "\n" + "#" * int(m[1]) + " ", markup)
    return plain_text(re.sub(r"</(?:td|th)>", " | ", markup))


def render_html(content, toc, report, cover, template, scripts=()):
    fields = {slot: html.escape(str(report[key]), quote=True) for slot, key in (
        ("ORGANIZATION", "organization"), ("TEAM", "team"), ("TITLE", "title"), ("SUBTITLE", "subtitle"),
        ("AUTHOR", "author"), ("MARKING", "classification"), ("NON_ENDORSEMENT", "non_endorsement"),
        ("VERSION", "version"), ("ACCENT", "accent_color"))}
    fields["BODY"] = content
    fields["TOC"] = "\n".join(toc)
    fields["COVER"] = "\n".join(f"<div><dt>{html.escape(k)}</dt><dd>{html.escape(str(v))}</dd></div>"
                                for k, v in cover if v)
    fields["KEYWORDS"] = html.escape(", ".join(report["keywords"]))
    fields["EDITION"] = "FINAL RELEASE" if report["release"] else "DRAFT FOR REVIEW"
    fields["EDITION_CLASS"] = "release" if report["release"] else "draft"
    fields["SCRIPT_CSP"] = script_csp(scripts)
    return SLOT.sub(lambda m: fields[m[1]], template)


@contextmanager
def publishing(folder):
    """Serialize concurrent publishers targeting the same deliverables folder."""
    if os.name == "nt":
        import msvcrt
        with (folder / ".publish.lock").open("a+b") as lock:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fd = os.open(folder, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def install_outputs(files):
    """Restore the previous versioned files and stable copy on a failed replacement."""
    backups = {}
    for staged, target in files:
        backup = staged.with_name(staged.name + ".previous")
        if target.is_symlink():
            backup.symlink_to(os.readlink(target))
        elif target.exists():
            if not target.is_file():
                raise ValueError(f"Output path is not a file: {target}")
            try:
                os.link(target, backup)
            except OSError:
                shutil.copy2(target, backup)
        backups[target] = backup
    installed = []
    try:
        for staged, target in files:
            staged.replace(target)
            installed.append(target)
    except OSError:
        for target in reversed(installed):
            backup = backups[target]
            if backup.exists() or backup.is_symlink():
                backup.replace(target)
            else:
                target.unlink()
        raise


def publish(args):
    standalone = args.standalone_md
    start = args.case_dir or (standalone.resolve().parent if standalone else Path.cwd())
    root, case = load_case(start, required=not standalone or bool(args.case_dir), explicit=bool(args.case_dir))
    # Check attribution in the source even if a CLI override or a nested field shadows it.
    warnings = check_guards("", metadata={k: case[k] for k in ("organization", "team") if k in case})
    warnings += check_guards("", metadata=case.get("report"))
    report = settings(args, case)
    body = (read_source(standalone, False, "standalone report") if standalone else
            assemble_case(root, case, report, args.allow_missing))
    templates = (root / "report/src/neutral_report.html", root / "report/src/template.html")
    template_path = next((p for p in templates if p.is_file()), ASSETS / "neutral_report.html")
    template = template_path.read_text(encoding="utf-8")
    warnings += check_guards(body, metadata=report, template=template)
    audit = audit_template(template, complete=True)
    renderer = MarkdownRenderer(audit.ids)
    content = renderer.blocks(body.splitlines())
    warnings += check_guards(report_prose(content))
    identity = json.dumps(report, ensure_ascii=False, sort_keys=True)
    build_id = hashlib.sha256((identity + "\0" + template + "\0" + body).encode()).hexdigest()[:10]
    cover = document_control(report, build_id)
    markdown = markdown_document(report, cover, body)
    warnings += check_guards(markdown)
    for message in dict.fromkeys(warnings):
        print(message, file=sys.stderr)

    org = unicodedata.normalize("NFC", report["organization"])
    slug = re.sub(r"[^\w]+", "_", org).strip("_")
    if not slug:
        raise ValueError("The customer organization must contain a letter or number")
    edition = "" if report["release"] else "_DRAFT"
    kind = {"hunt": "Hunt_Report"}.get((case or {}).get("report_type"), "Incident_Report")
    stem = f"{slug}_{kind}_v{report['version']}{edition}_{report['date_iso']}"
    if not standalone and report.get("stem") is not None:
        stem = report["stem"]
        if (not isinstance(stem, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,180}", stem)
                or stem.endswith(".") or re.match(r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", stem, re.I)):
            raise ValueError("report.stem must be a safe filename stem")
    out = (args.output_dir or ((standalone.resolve().parent if standalone else root) / "deliverables")).resolve()
    outputs = {stem + ".md": markdown}
    if not standalone and report["stable_md"]:
        outputs["storyline_report.md"] = markdown
    if not args.markdown_only:
        outputs[stem + ".html"] = render_html(content, renderer.toc, report, cover, template, audit.scripts)
    if standalone and any(standalone.resolve() == (out / name).resolve() for name in outputs):
        raise ValueError("An output would overwrite the standalone source")
    out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out) as staging:
        files = []
        for name, contents in outputs.items():
            staged = Path(staging) / name
            # A custom stem can coincide with the stable copy on a case-insensitive volume.
            if staged.exists():
                continue
            with staged.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(contents)
            files.append((staged, out / name))
        with publishing(out):
            install_outputs(files)
    for name in outputs:
        print(out / name)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case-dir", type=Path)
    parser.add_argument("--standalone-md", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--org", "--organization", dest="organization")
    for option in ("team", "title", "subtitle", "prepared-for", "author", "author-title", "scope-line",
                   "version", "classification", "accent-color", "non-endorsement"):
        parser.add_argument("--" + option)
    parser.add_argument("--date", "--date-iso", dest="date_iso")
    parser.add_argument("--release", action="store_true", default=None, help="Use release marking")
    parser.add_argument("--markdown-only", action="store_true", help="Publish only the guarded Markdown edition")
    parser.add_argument("--allow-missing", action="store_true", help="Identify missing storyline or annex inputs in the report")
    try:
        publish(parser.parse_args())
        return 0
    except (ValueError, OSError) as exc:
        print(f"Build stopped: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
