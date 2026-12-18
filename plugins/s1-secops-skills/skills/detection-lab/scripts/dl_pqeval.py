#!/usr/bin/env python3
"""Offline evaluator for the PowerQuery subset that detection rule bodies use.

It runs a rule body over cached or synthetic events on the laptop, so tuning,
threshold sweeps and positive and negative tests do not cost a tenant query
each. It is deliberately narrow. Anything outside the subset raises
Unsupported, and the caller sends that query to the tenant instead: the
evaluator never guesses.

Supported:
  initial filter, | filter, | let, | columns, | group ... by, | sort, | limit,
  | nolimit; and/or/not (&&, ||, !), = == != < <= > >=, field = *,
  contains / matches / starts_with / ends_with (case-insensitive by default,
  :anycase / :matchcase, list form), in / in:anycase, arithmetic, ternary,
  timebucket in group keys; count, sum, avg, min, max, estimate_distinct
  (exact here: approximate on the tenant), array_agg_distinct, array_agg, any;
  lower, upper, len, number, string, bool, abs, floor, ceil, substr,
  net_rfc1918.

Semantics follow what was measured on a live tenant (dl_lint and the
powerquery skill's live regression suite):
  - a backslash in a string literal escapes the next character and is dropped
    ('\\.' reaches a regex as '.', '\\\\' as one backslash);
  - == null in a filter is HTTP 500; in let, ternaries and aggregates it
    matches an absent field;
  - a bare word in the initial filter, and a | filter whose whole expression
    is a bare name or !name, is a text search of `message`;
  - contains and matches are case-insensitive by default, = and in are
    case-sensitive; matches is an unanchored search;
  - before the first | group a quoted number equals the number; after it,
    comparisons are strict;
  - 'x not in (...)' and 'NOT x contains' without parentheses are refused
    (they return wrong results on the tenant; lint them).

Library use:
  from dl_pqeval import run_query, compile_query
  rows = run_query("a='x' | group n=count() by host", events)
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import math
import re
from typing import Any, Callable

__all__ = ["Unsupported", "PQError", "Compiled", "compile_query", "run_query", "field_refs", "split_stages",
           "parse_ts", "APPROXIMATE_AGGS"]


class Unsupported(Exception):
    """The query uses something the offline evaluator does not model. Run it on the tenant."""


class PQError(Exception):
    """Measured on the tenant: it rejects this query, or silently returns 0 rows (the message says which)."""


APPROXIMATE_AGGS = {"estimate_distinct"}

# ----------------------------------------------------------------------------- lexing

def _strip_comments(q: str) -> str:
    """Remove // comments outside string literals. A comment runs to the end of its line (measured)."""
    out, i, quote = [], 0, None
    while i < len(q):
        ch = q[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < len(q):
                out.append(q[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            out.append(ch)
        elif ch == "/" and q[i + 1:i + 2] == "/":
            while i < len(q) and q[i] != "\n":
                i += 1
            continue
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def split_stages(q: str) -> list[str]:
    """Split on top-level | (not ||, not inside quotes or parentheses). Stage 0 is the initial filter."""
    q = _strip_comments(q)
    parts, cur, depth, quote, i = [], [], 0, None, 0
    while i < len(q):
        ch = q[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(q):
                cur.append(q[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth -= 1
            cur.append(ch)
        elif ch == "|" and q[i + 1:i + 2] == "|":
            cur.append("||")
            i += 2
            continue
        elif ch == "|" and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    if quote:
        raise PQError("Start quote with no matching end quote")
    parts.append("".join(cur).strip())
    return parts


_TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<num>\d+(?:\.\d+)?(?![\w.]))
  | (?P<op>==|!=|<=|>=|&&|\|\||[=<>!+\-*/%?:(),])
  | (?P<ident>[A-Za-z_@$][\w.@$]*(?::[A-Za-z_][\w.]*)?)
""", re.X)


def _read_string(q: str, i: int) -> tuple[str, int]:
    """A PowerQuery string literal starting at q[i]. Returns (value, next index)."""
    raw = False
    if q[i] in "rR" and i + 1 < len(q) and q[i + 1] in "'\"":
        raw, i = True, i + 1
    quote = q[i]
    if q[i:i + 3] in ("'''", '"""'):
        raise Unsupported("triple-quoted strings")
    i += 1
    out = []
    while i < len(q):
        ch = q[i]
        if ch == "\\" and i + 1 < len(q):
            if raw:
                out.append(ch + q[i + 1])
                i += 2
                continue
            out.append(q[i + 1])  # the backslash escapes the next character and is dropped (measured)
            i += 2
            continue
        if ch == quote:
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise PQError("Start quote with no matching end quote")


def _tokenize(s: str) -> list[tuple[str, Any]]:
    toks: list[tuple[str, Any]] = []
    i = 0
    while i < len(s):
        ch = s[i]
        if ch in "'\"" or (ch in "rR" and s[i + 1:i + 2] in ("'", '"') and (i == 0 or not (s[i - 1].isalnum() or s[i - 1] == "_"))):
            val, i = _read_string(s, i)
            toks.append(("str", val))
            continue
        if ch == "`":
            raise PQError("Backtick-quoted identifiers are rejected (HTTP 400 \"Don't understand [`]\")")
        m = _TOKEN_RE.match(s, i)
        if not m:
            raise Unsupported(f"cannot read {s[i:i + 20]!r}")
        i = m.end()
        kind = m.lastgroup
        if kind == "ws":
            continue
        val = m.group(kind)
        if kind == "num":
            toks.append(("num", float(val) if "." in val else int(val)))
        elif kind == "ident" and i < len(s) and s[i] == "[":
            if s[i:i + 3] == "[*]":
                # measured: the wildcard accessor is accepted (as a group key and in a filter)
                raise Unsupported("wildcard array accessor [*]: the tenant accepts it, the evaluator does not model it")
            raise PQError("Indexed array fields ([0]) and bracket keys (['key']) return HTTP 400")
        elif kind == "ident" and i + 1 < len(s) and s[i] == "-" and (s[i + 1].isalpha() or s[i + 1] == "_"):
            # measured: a-b is a subtraction when either side was used earlier in the query, else one field name
            raise Unsupported(f"hyphenated name {val}-...: a field name or a subtraction depending on earlier use")
        elif kind == "ident" and i < len(s) and s[i] in "'\"" and val.endswith("."):
            raise Unsupported("dot-quote sub-field (obj.\"key\"): HTTP 400 in columns, unverified in a filter")
        else:
            toks.append((kind, val))
    toks.append(("end", None))
    return toks


# ----------------------------------------------------------------------------- parsing

KEYWORDS_BOOL = {"and", "or", "not"}
STRING_OPS = {"contains", "matches", "starts_with", "ends_with"}


class Node:
    __slots__ = ("kind", "a", "b", "c", "op", "mod")

    def __init__(self, kind, a=None, b=None, c=None, op=None, mod=None):
        self.kind, self.a, self.b, self.c, self.op, self.mod = kind, a, b, c, op, mod

    def __repr__(self):  # pragma: no cover - debugging aid
        return f"Node({self.kind},{self.op},{self.a!r},{self.b!r})"


class _Parser:
    def __init__(self, text: str):
        self.t = _tokenize(text)
        self.i = 0

    def peek(self, k=0):
        return self.t[min(self.i + k, len(self.t) - 1)]

    def take(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def accept(self, kind, val=None):
        tok = self.peek()
        if tok[0] == kind and (val is None or (isinstance(tok[1], str) and tok[1].lower() == val)):
            self.i += 1
            return tok
        return None

    def expect(self, kind, val=None):
        tok = self.accept(kind, val)
        if not tok:
            raise Unsupported(f"the evaluator cannot parse this near {self.peek()[1]!r}: run it on the tenant")
        return tok

    def at_end(self):
        return self.peek()[0] == "end"

    # expr := ternary
    def expr(self):
        return self.ternary()

    def ternary(self):
        cond = self.orx()
        if self.accept("op", "?"):
            a = self.ternary()
            self.expect("op", ":")
            b = self.ternary()
            return Node("tern", cond, a, b)
        return cond

    def orx(self):
        left = self.andx()
        while True:
            if self.accept("op", "||") or self.accept("ident", "or"):
                left = Node("or", left, self.andx())
            else:
                return left

    def _starts_operand(self):
        k, v = self.peek()
        if k in ("str", "num"):
            return True
        if k == "op" and v in ("(", "!"):
            return True
        if k == "ident" and v.lower() not in ("and", "or", "by", "in", "contains", "matches", "starts_with", "ends_with") \
                and not v.lower().startswith(("in:", "contains:", "matches:", "starts_with:", "ends_with:")):
            return True
        return False

    def andx(self):
        left = self.notx()
        while True:
            if self.accept("op", "&&") or self.accept("ident", "and"):
                left = Node("and", left, self.notx())
            elif self._starts_operand():  # juxtaposition is AND
                left = Node("and", left, self.notx())
            else:
                return left

    def notx(self):
        if self.accept("op", "!"):
            if self.peek() == ("op", "("):
                return Node("not", self.notx())
            # ! applied to a bare operand: the negation binds to the operand only
            operand = self.unary()
            if self._peek_cmp():
                raise PQError("'!x contains' or '!x =' without parentheses returns 0 rows with no error; write !(x contains ...)")
            return Node("not", Node("bare", operand))
        if self.peek()[0] == "ident" and self.peek()[1].lower() == "not":
            self.take()
            if self.peek() == ("op", "("):
                return Node("not", self.notx())
            raise PQError("'NOT x contains' or 'NOT x =' without parentheses returns 0 rows with no error; write !(x contains ...)")
        return self.comparison()

    def _peek_cmp(self):
        k, v = self.peek()
        if k == "op" and v in ("=", "==", "!=", "<", "<=", ">", ">="):
            return True
        return k == "ident" and v.split(":")[0].lower() in STRING_OPS | {"in", "not"}

    def comparison(self):
        left = self.additive()
        k, v = self.peek()
        if k == "op" and v in ("=", "==", "!=", "<", "<=", ">", ">="):
            self.take()
            if v in ("=", "==") and self.peek() == ("op", "*"):
                self.take()
                return Node("present", left)
            if v == "!=" and self.peek() == ("op", "*"):
                raise PQError("field != * is not valid (HTTP 400)")
            if v in ("=", "==") and self.peek()[0] == "op" and self.peek()[1] == ":":
                raise Unsupported("=:anycase outside a lookup")
            right = self.additive()
            return Node("cmp", left, right, op="==" if v == "=" else v)
        if k == "ident":
            base, _, mod = v.lower().partition(":")
            if base in STRING_OPS:
                self.take()
                right = self._list_or_operand()
                return Node("strop", left, right, op=base, mod=mod or None)
            if base == "in":
                self.take()
                if self.peek() != ("op", "("):
                    raise Unsupported("in without a list")
                lst = self._list_or_operand()
                if lst.kind != "list":
                    lst = Node("list", [lst])
                return Node("in", left, lst, mod=mod or None)
            if base == "not" and self.peek(1)[0] == "ident" and self.peek(1)[1].lower().startswith("in"):
                raise PQError("'x not in (...)' is wrong: one value returns 0 rows with no error, two or more give HTTP 400; "
                              "write !(x in (...))")
        return left

    def _list_or_operand(self):
        if self.peek() == ("op", "("):
            # a parenthesised list or a single parenthesised value
            self.take()
            if self.peek()[0] == "op" and self.peek()[1] == "|":
                raise Unsupported("subquery")
            items = [self.expr()]
            while self.accept("op", ","):
                items.append(self.expr())
            self.expect("op", ")")
            return Node("list", items)
        return self.additive()

    def additive(self):
        left = self.mult()
        while True:
            tok = self.peek()
            if tok[0] == "op" and tok[1] in ("+", "-"):
                self.take()
                left = Node("arith", left, self.mult(), op=tok[1])
            else:
                return left

    def mult(self):
        left = self.unary()
        while True:
            tok = self.peek()
            if tok[0] == "op" and tok[1] in ("*", "/", "%"):
                self.take()
                left = Node("arith", left, self.unary(), op=tok[1])
            else:
                return left

    def unary(self):
        if self.accept("op", "-"):
            return Node("neg", self.unary())
        return self.primary()

    def primary(self):
        k, v = self.take()
        if k == "num":
            return Node("lit", v)
        if k == "str":
            return Node("lit", v)
        if k == "op" and v == "(":
            e = self.expr()
            if self.accept("op", ","):
                items = [e, self.expr()]
                while self.accept("op", ","):
                    items.append(self.expr())
                self.expect("op", ")")
                return Node("list", items)
            self.expect("op", ")")
            return Node("paren", e)
        if k == "op" and v == "*":
            raise Unsupported("all-field * search")
        if k == "ident":
            low = v.lower()
            if low == "true":
                return Node("lit", True)
            if low == "false":
                return Node("lit", False)
            if low == "null":
                return Node("null")
            if self.peek() == ("op", "("):
                self.take()
                args = []
                if not self.accept("op", ")"):
                    args.append(self.expr())
                    while self.accept("op", ","):
                        args.append(self.expr())
                    self.expect("op", ")")
                return Node("call", low, args)
            return Node("field", v)
        raise Unsupported(f"the evaluator cannot parse this near {v!r}: run it on the tenant")


def parse_expr(text: str) -> Node:
    p = _Parser(text)
    if p.at_end():
        raise Unsupported("empty expression")
    e = p.expr()
    if not p.at_end():
        raise Unsupported(f"the evaluator cannot parse this near {p.peek()[1]!r}: run it on the tenant")
    return e


def _split_top(text: str, sep: str = ",") -> list[str]:
    out, cur, depth, quote, i = [], [], 0, None, 0
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth -= 1
            cur.append(ch)
        elif ch == sep and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur).strip())
    return [x for x in out if x != ""]


def _split_assign(item: str) -> tuple[str | None, str]:
    """('name', 'expr') for 'name = expr'; (None, item) for a bare expression or a 'field = *' presence test."""
    m = re.match(r"\s*([A-Za-z_@$][\w.@$]*|'[^']+'|\"[^\"]+\")\s*=(?!=)\s*(.*)$", item, re.S)
    if m and not m.group(2).startswith("*"):
        name = m.group(1)
        return (name[1:-1] if name[0] in "'\"" else name), m.group(2)  # quoted names are accepted (measured)
    return None, item


def _split_by(text: str) -> tuple[str, str | None]:
    """Split a group body at the top-level 'by' keyword."""
    depth, quote, i = 0, None, 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and text[i:i + 2].lower() == "by" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_.")) \
                and (i + 2 >= len(text) or not (text[i + 2].isalnum() or text[i + 2] in "_.")):
            return text[:i].strip(), text[i + 2:].strip()
        i += 1
    return text.strip(), None


# ----------------------------------------------------------------------------- values

def parse_ts(v: Any) -> int | None:
    """Event time as integer nanoseconds. Accepts ns / us / ms / s numbers or digit strings, and ISO-8601 text."""
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)) or (isinstance(v, str) and re.fullmatch(r"\d+(\.\d+)?", v)):
        x = float(v)
        if x >= 1e17:
            return int(x)
        if x >= 1e14:
            return int(x * 1e3)
        if x >= 1e11:
            return int(x * 1e6)
        return int(x * 1e9)
    if isinstance(v, str):
        s = v.strip().replace("Z", "+00:00")
        try:
            t = dt.datetime.fromisoformat(s)
        except ValueError:
            return None
        if t.tzinfo is None:
            t = t.replace(tzinfo=dt.timezone.utc)
        return int(t.timestamp() * 1e9)
    return None


def _num(v: Any, strict: bool = False) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if not strict and isinstance(v, str):
        try:
            return float(v.strip())
        except ValueError:
            return None
    return None


def _truthy(v: Any) -> bool:
    if v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0 and not (isinstance(v, float) and math.isnan(v))
    if isinstance(v, str):
        return v != "" and v.lower() != "false"
    return bool(v)


def _s(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


_UNIT_NS = {"s": 10 ** 9, "m": 60 * 10 ** 9, "h": 3600 * 10 ** 9, "d": 86400 * 10 ** 9, "w": 7 * 86400 * 10 ** 9}


def _bucket_ns(spec: str) -> int:
    m = re.fullmatch(r"\s*(\d*)\s*(s|sec|second|seconds|m|min|minute|minutes|h|hr|hour|hours|d|day|days|w|week|weeks)\s*", str(spec), re.I)
    if not m:
        raise Unsupported(f"timebucket unit {spec!r}")
    n = int(m.group(1) or 1)
    return n * _UNIT_NS[m.group(2)[0].lower()]


# ----------------------------------------------------------------------------- evaluation

class _Ctx:
    """Evaluation context for one expression position."""

    def __init__(self, where: str, strict: bool):
        self.where = where      # 'initial', 'filter', 'let', 'columns', 'group'
        self.strict = strict    # after the first | group, comparisons are strict


def _text_search(row: dict, needle: Any) -> bool:
    if "message" not in row:
        raise Unsupported("a bare word is a text search of `message`, which the cached events do not carry")
    return _s(needle).lower() in _s(row.get("message")).lower()


def _is_num(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _is_mixed(a: Any, b: Any) -> bool:
    if a is None or b is None:
        return False
    if isinstance(a, bool) != isinstance(b, bool):
        return True
    return (_is_num(a) and isinstance(b, str)) or (isinstance(a, str) and _is_num(b))


def _mixed_cmp(n: Node, a: Any, b: Any, ctx: "_Ctx") -> bool:
    """A number compared with text. Measured on a live tenant:
    - in the initial filter and in a | filter before the first | group or | limit, an event field compared with a
      quoted number is compared as numbers (=, !=, <, >; '8652.0' equals 8652);
    - the same comparison on a value computed by | let is never equal;
    - inside an aggregate of the first | group, and anywhere after a | group, = is false, != is true and < / > are
      false: no conversion.
    Every other position is not measured, so the evaluator does not guess."""
    if isinstance(a, bool) or isinstance(b, bool):
        raise Unsupported("comparing true/false with another type is not measured")
    if ctx.where in ("initial", "filter"):
        if n.c == "event_vs_text":
            x, y = _num(a), _num(b)
            if x is None or y is None:
                raise Unsupported("comparing a number field with non-numeric quoted text is not measured")
            return {"==": x == y, "!=": x != y, "<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[n.op]
        if n.c == "computed" and n.op == "==":
            return False
        raise Unsupported("comparing a number with quoted text here is not measured")
    if ctx.where == "group" or (ctx.strict and ctx.where == "post"):
        return n.op == "!="
    raise Unsupported("comparing a number with quoted text here is not measured")


def _mixed_in(n: Node, v: Any, items: list, ctx: "_Ctx") -> bool:
    """x in (...) mixing numbers and quoted numbers. Measured: an event field is compared as numbers in the initial
    filter, in a | filter and in an aggregate of the first | group. Other positions are not measured."""
    if n.c == "event_vs_text" and not ctx.strict and ctx.where in ("initial", "filter", "group"):
        x = _num(v)
        return x is not None and any(_num(w) is not None and _num(w) == x for w in items)
    raise Unsupported("x in (...) mixing numbers and quoted text here is not measured")


def _eq(a: Any, b: Any, strict: bool) -> bool:
    """= / ==: case-sensitive for text. Mixed number / text comparisons go through _mixed_cmp first."""
    if a is None or b is None:
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        return _s(a).lower() == _s(b).lower()
    an, bn = isinstance(a, (int, float)), isinstance(b, (int, float))
    if an and bn:
        return float(a) == float(b)
    if an != bn:
        if strict:
            return False
        x, y = _num(a), _num(b)
        return x is not None and y is not None and x == y
    return _s(a) == _s(b)


def _cmp(a: Any, b: Any, op: str, strict: bool) -> bool:
    if op == "==":
        return _eq(a, b, strict)
    if op == "!=":
        if a is None or b is None:
            return (a is None) != (b is None)
        return not _eq(a, b, strict)
    if a is None or b is None:
        return False
    x, y = _num(a), _num(b)
    if x is None or y is None:
        x, y = _s(a), _s(b)
    return {"<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[op]


def _regex(pattern: str, matchcase: bool):
    try:
        return re.compile(pattern, 0 if matchcase else re.I)
    except re.error as exc:
        raise PQError(f"invalid regex {pattern!r}: {exc}")


_REGEX_CACHE: dict = {}


def _strop(op: str, val: Any, needle: Any, mod: str | None) -> bool:
    if val is None:
        return False
    matchcase = mod == "matchcase"
    s = _s(val)
    n = _s(needle)
    if op == "matches":
        key = (n, matchcase)
        rx = _REGEX_CACHE.get(key)
        if rx is None:
            rx = _REGEX_CACHE[key] = _regex(n, matchcase)
        return rx.search(s) is not None
    if not matchcase:
        s, n = s.lower(), n.lower()
    if op == "contains":
        return n in s
    if op == "starts_with":
        return s.startswith(n)
    return s.endswith(n)


def _rfc1918(v: Any) -> bool:
    try:
        ip = ipaddress.ip_address(_s(v))
    except ValueError:
        return False
    return ip.version == 4 and any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _fn_substr(s, start, n=None):
    s = _s(s)
    start = int(_num(start) or 0)
    return s[start:] if n is None else s[start:start + int(_num(n) or 0)]


FUNCTIONS: dict[str, Callable] = {
    "lower": lambda x: None if x is None else _s(x).lower(),
    "upper": lambda x: None if x is None else _s(x).upper(),
    "len": lambda x: 0 if x is None else len(_s(x)),
    "number": lambda x: 0 if x is None else (_num(x) if _num(x) is not None else float("nan")),
    "string": lambda x: _s(x),
    "bool": lambda x: _truthy(x),
    "abs": lambda x: None if _num(x) is None else abs(_num(x)),
    "floor": lambda x: None if _num(x) is None else math.floor(_num(x)),
    "ceil": lambda x: None if _num(x) is None else math.ceil(_num(x)),
    "substr": _fn_substr,
    "net_rfc1918": _rfc1918,
}

# each one measured: HTTP 400 "Unknown function". isempty() is a real function (not modelled, so UNSUPPORTED)
KNOWN_NOT_FUNCTIONS = {"round", "count_distinct", "coalesce", "ifnull", "bin", "isnotempty", "count_if", "countif"}
AGGREGATES = {"count", "sum", "avg", "min", "max", "estimate_distinct", "array_agg_distinct", "array_agg", "any"}


def _eval(n: Node, row: dict, ctx: _Ctx) -> Any:
    k = n.kind
    if k == "lit":
        return n.a
    if k == "null":
        return None
    if k == "field":
        return row.get(n.a)
    if k == "paren":
        return _eval(n.a, row, ctx)
    if k == "and":
        return _bool(n.a, row, ctx) and _bool(n.b, row, ctx)
    if k == "or":
        return _bool(n.a, row, ctx) or _bool(n.b, row, ctx)
    if k == "not":
        return not _bool(n.a, row, ctx)
    if k == "bare":
        return _bool(n.a, row, ctx)
    if k == "tern":
        return _eval(n.b, row, ctx) if _truthy(_eval(n.a, row, ctx)) else _eval(n.c, row, ctx)
    if k == "present":
        v = _eval(n.a, row, ctx)
        return v is not None
    if k == "cmp":
        if n.b.kind == "null" or n.a.kind == "null":
            if ctx.where in ("initial", "filter") and n.op == "==":  # pushed-down filter; after | limit or | group it is accepted
                raise PQError("Illegal value [null]: field == null in a filter returns HTTP 500")
            other = n.a if n.b.kind == "null" else n.b
            v = _eval(other, row, ctx)
            return (v is None) if n.op == "==" else (v is not None)
        a, b = _eval(n.a, row, ctx), _eval(n.b, row, ctx)
        if _is_mixed(a, b):
            return _mixed_cmp(n, a, b, ctx)
        return _cmp(a, b, n.op, ctx.strict)
    if k == "strop":
        v = _eval(n.a, row, ctx)
        needles = n.b.a if n.b.kind == "list" else [n.b]
        return any(_strop(n.op, v, _eval(x, row, ctx), n.mod) for x in needles)
    if k == "in":
        v = _eval(n.a, row, ctx)
        if v is None:
            return False
        items = [_eval(x, row, ctx) for x in n.b.a]
        if any(_is_mixed(v, w) for w in items):
            return _mixed_in(n, v, items, ctx)
        for w in items:
            if n.mod == "anycase":
                if _s(v).lower() == _s(w).lower():
                    return True
            elif _eq(v, w, ctx.strict):
                return True
        return False
    if k == "arith":
        a, b = _num(_eval(n.a, row, ctx)), _num(_eval(n.b, row, ctx))
        if a is None or b is None:
            return None
        if n.op == "+":
            return a + b
        if n.op == "-":
            return a - b
        if n.op == "*":
            return a * b
        if n.op == "/":
            return None if b == 0 else a / b
        return None if b == 0 else a % b
    if k == "neg":
        a = _num(_eval(n.a, row, ctx))
        return None if a is None else -a
    if k == "list":
        raise Unsupported("a value list outside in / contains")
    if k == "call":
        name = n.a
        if name in KNOWN_NOT_FUNCTIONS:
            raise PQError(f"Unknown function '{name}'")
        if name in AGGREGATES:
            raise Unsupported(f"{name}() outside | group")
        if name == "timebucket":
            raise Unsupported("timebucket outside group keys")
        fn = FUNCTIONS.get(name)
        if fn is None:
            raise Unsupported(f"function {name}()")
        return fn(*[_eval(a, row, ctx) for a in n.b])
    raise Unsupported(f"expression {k}")


def _bool(n: Node, row: dict, ctx: _Ctx) -> bool:
    if ctx.where == "initial" and n.kind in ("field", "lit") and not isinstance(n.a, bool):
        return _text_search(row, n.a)
    if n.kind == "bare" and ctx.where == "initial" and n.a.kind in ("field", "lit"):
        return _text_search(row, n.a.a)
    return _truthy(_eval(n, row, ctx))


# ----------------------------------------------------------------------------- field references

def _walk_fields(n: Node, out: set, initial: bool = False) -> None:
    if n is None or not isinstance(n, Node):
        return
    if n.kind == "field":
        out.add(n.a)
        return
    if n.kind == "call":
        for a in n.b:
            _walk_fields(a, out)
        return
    for child in (n.a, n.b, n.c):
        if isinstance(child, Node):
            _walk_fields(child, out)
        elif isinstance(child, list):
            for x in child:
                _walk_fields(x, out)


def _walk_initial(n: Node, out: set) -> None:
    """Like _walk_fields, but a bare word in a boolean position of the initial filter is a text search of `message`."""
    if n is None:
        return
    if n.kind in ("field", "lit") and not isinstance(n.a, bool):
        out.add("message")
        return
    if n.kind == "bare" and n.a.kind in ("field", "lit"):
        out.add("message")
        return
    if n.kind in ("and", "or"):
        _walk_initial(n.a, out)
        _walk_initial(n.b, out)
        return
    if n.kind in ("not", "paren"):
        _walk_initial(n.a, out)
        return
    _walk_fields(n, out)


# ----------------------------------------------------------------------------- stages

class Stage:
    def __init__(self, kind: str, text: str):
        self.kind, self.text = kind, text
        self.expr: Node | None = None
        self.items: list[tuple[str, Node]] = []
        self.aggs: list[tuple[str, str, list[Node]]] = []
        self.keys: list[tuple[str, Any]] = []
        self.sort: list[tuple[str, bool]] = []
        self.limit: int | None = None
        self.whole_bare: bool = False


_SUPPORTED_CMDS = {"filter", "let", "columns", "group", "sort", "limit", "nolimit"}
_KNOWN_UNSUPPORTED = {"join", "union", "lookup", "parse", "transpose", "compare", "top", "dataset", "datasource", "savelookup",
                      "sql", "left", "inner", "outer", "right", "full", "expand", "fields", "dedup", "rename", "annotate", "csv"}


def _compile_agg(text: str) -> tuple[str, list[Node]]:
    m = re.match(r"\s*([A-Za-z_]\w*)\s*\((.*)\)\s*$", text, re.S)
    if not m:
        raise Unsupported(f"aggregate {text!r}")
    fn = m.group(1).lower()
    if fn in KNOWN_NOT_FUNCTIONS:
        raise PQError(f"Unknown function '{fn}'")
    if fn in ("first", "last"):
        raise Unsupported(f"{fn}() (needs the tenant's sort order)")
    if fn not in AGGREGATES and not re.fullmatch(r"p\d{1,2}|percentile", fn):
        raise Unsupported(f"aggregate {fn}()")
    if re.fullmatch(r"p\d{1,2}|percentile", fn):
        raise Unsupported(f"{fn}() is approximate on the tenant")
    inner = m.group(2).strip()
    if re.match(r"distinct\b", inner, re.I):
        raise PQError("count(distinct x) is a parse error")
    args = [parse_expr(a) for a in _split_top(inner)] if inner else []
    for a in args:
        if a.kind == "present":
            raise PQError("count(field = *) fails with \"Don't understand [*]\"")
    return fn, args


def _compile_stage(text: str) -> Stage:
    m = re.match(r"([A-Za-z_]+)\b\s*(.*)$", text, re.S)
    if not m:
        raise Unsupported(f"the evaluator cannot parse this near {text[:20]!r}: run it on the tenant")
    cmd, body = m.group(1).lower(), m.group(2)
    if cmd == "head":
        raise PQError("| head is not a command")
    if cmd not in _SUPPORTED_CMDS:
        raise Unsupported(f"| {cmd}" if cmd in _KNOWN_UNSUPPORTED else f"unknown command | {cmd}")
    st = Stage(cmd, body)
    if cmd == "filter":
        st.expr = parse_expr(body)
        st.whole_bare = st.expr.kind == "field" or (st.expr.kind == "not" and st.expr.a.kind == "bare" and st.expr.a.a.kind == "field")
    elif cmd == "let":
        for item in _split_top(body):
            name, rhs = _split_assign(item)
            if not name:
                raise Unsupported(f"let item the evaluator cannot read: {item[:40]!r}")
            st.items.append((name, parse_expr(rhs)))
    elif cmd == "columns":
        if body.strip() == "*":
            raise PQError("| columns * is a parse error")
        for item in _split_top(body):
            name, rhs = _split_assign(item)
            st.items.append((name or item.strip(), parse_expr(rhs if name else item)))
    elif cmd == "group":
        aggs_text, by_text = _split_by(body)
        for item in _split_top(aggs_text):
            name, rhs = _split_assign(item)
            fn, args = _compile_agg(rhs)
            st.aggs.append((name or rhs.strip(), fn, args))
        for item in _split_top(by_text or ""):
            name, rhs = _split_assign(item)
            tb = re.match(r"\s*timebucket\s*\((.*)\)\s*$", rhs, re.S | re.I)
            if tb:
                args = [parse_expr(a) for a in _split_top(tb.group(1))]
                if len(args) == 1:
                    st.keys.append((name or "timestamp", ("timebucket", Node("field", "timestamp"), args[0])))
                elif len(args) == 2:
                    st.keys.append((name or "timestamp", ("timebucket", args[0], args[1])))
                else:
                    raise Unsupported("timebucket form")
            else:
                st.keys.append((name or rhs.strip(), parse_expr(rhs)))
    elif cmd == "sort":
        for item in _split_top(body):
            item = item.strip()
            mm = re.fullmatch(r"([+-]?)\s*([A-Za-z_@$][\w.@$]*)", item)
            if not mm:
                raise (PQError("sort field desc|asc is a parse error") if re.search(r"\s(asc|desc)\s*$", item, re.I)
                       else Unsupported(f"sort {item!r}"))
            st.sort.append((mm.group(2), mm.group(1) == "-"))
    elif cmd == "limit":
        if not re.fullmatch(r"\s*\d+\s*", body):
            raise Unsupported(f"limit {body!r}")
        st.limit = int(body)
    return st


class Compiled:
    """A compiled query: run it with .run(rows, initial=True|False)."""

    def __init__(self, query: str):
        self.query = query
        parts = split_stages(query)
        self.initial_text = parts[0]
        if self.initial_text.strip() == "*" or self.initial_text.strip().startswith("* "):
            raise Unsupported("all-field * search")
        self.initial: Node | None = parse_expr(self.initial_text) if self.initial_text else None
        self.stages = [_compile_stage(p) for p in parts[1:]]
        self._check_lets()
        self._mark_mixed()
        self.approximate = any(fn in APPROXIMATE_AGGS for s in self.stages for _, fn, _ in s.aggs)
        first_group = next((i for i, s in enumerate(self.stages) if s.kind == "group"), len(self.stages))
        self.first_group = first_group
        # row-local prefix: stages before the first group/sort/limit can be applied once per event
        self.row_local = 0
        for s in self.stages:
            if s.kind in ("filter", "let", "columns"):
                self.row_local += 1
            else:
                break

    def _mark_mixed(self):
        """Tag comparisons by where their operands come from (see _mixed_cmp): an event field against quoted text,
        or a value computed by | let."""
        computed: set[str] = set()

        def mark(n):
            if isinstance(n, list):
                for x in n:
                    mark(x)
                return
            if not isinstance(n, Node):
                return
            if n.kind in ("cmp", "in"):
                ops = [n.a] + (list(n.b.a) if n.kind == "in" else [n.b])
                fields = [o for o in ops if o.kind == "field"]
                texts = [o for o in ops if o.kind == "lit" and isinstance(o.a, str)]
                if any(f.a in computed for f in fields):
                    n.c = "computed"
                elif n.a.kind == "field" and texts:
                    n.c = "event_vs_text"
                elif n.kind == "cmp" and n.b.kind == "field" and n.a.kind == "lit" and isinstance(n.a.a, str):
                    n.c = "event_vs_text"
                return
            for ch in (n.a, n.b, n.c):
                mark(ch)

        if self.initial is not None:
            mark(self.initial)
        for s in self.stages:
            mark(s.expr)
            for _, e in s.items:
                mark(e)
            for _, _, args in s.aggs:
                mark(args)
            for _, kv in s.keys:
                mark(kv[1:] if isinstance(kv, tuple) else kv)
            if s.kind == "let":
                for name, e in s.items:
                    if e.kind != "field" or e.a in computed:
                        computed.add(name)
            elif s.kind in ("group", "columns"):
                computed = set()

    def _check_lets(self):
        seen = set()
        for s in self.stages:
            if s.kind == "let":
                for name, _ in s.items:
                    if name in seen:
                        raise PQError(f"duplicate definition of field '{name}'")
                    seen.add(name)
            elif s.kind in ("group", "columns"):
                seen = set()

    def fields(self) -> set[str]:
        """Event fields the query reads (names it defines itself are excluded)."""
        out: set[str] = set()
        defined: set[str] = set()
        if self.initial is not None:
            _walk_initial(self.initial, out)
        for s in self.stages:
            got: set[str] = set()
            if s.kind == "filter" and s.whole_bare:
                out.add("message")  # | filter x is a text search of `message`
                continue
            if s.expr is not None:
                _walk_fields(s.expr, got)
            for _, e in s.items:
                _walk_fields(e, got)
            for _, _, args in s.aggs:
                for a in args:
                    _walk_fields(a, got)
            for _, kv in s.keys:
                if isinstance(kv, tuple):
                    _walk_fields(kv[1], got)
                else:
                    _walk_fields(kv, got)
            out |= {f for f in got if f not in defined}
            if s.kind == "let":
                defined |= {n for n, _ in s.items}
            if s.kind in ("group", "columns"):
                break  # after a reshape every name is a computed column
        return out

    def initial_match(self, row: dict) -> bool:
        if self.initial is None:
            return True
        return _bool(self.initial, row, _Ctx("initial", False))

    def prefix(self, rows: list[dict], initial: bool = True) -> list[dict]:
        """Apply the initial filter (optional) and the row-local stage prefix."""
        out = []
        for r in rows:
            if initial and not self.initial_match(r):
                continue
            r2 = self._row_stages(dict(r), self.stages[:self.row_local])
            if r2 is not None:
                out.append(r2)
        return out

    def _row_stages(self, row: dict, stages: list[Stage]) -> dict | None:
        for s in stages:
            ctx = _Ctx(s.kind, False)
            if s.kind == "filter":
                if s.whole_bare:  # | filter x and | filter !x are text searches of `message` (measured)
                    neg = s.expr.kind == "not"
                    hit = _text_search(row, s.expr.a.a.a if neg else s.expr.a)
                    if hit == neg:
                        return None
                    continue
                if not _bool(s.expr, row, ctx):
                    return None
            elif s.kind == "let":
                for name, e in s.items:
                    row[name] = _eval(e, row, ctx)
            elif s.kind == "columns":
                row = {name: _eval(e, row, ctx) for name, e in s.items}
        return row

    def rest(self, rows: list[dict]) -> list[dict]:
        """Run the stages after the row-local prefix over already-prefixed rows."""
        strict = False
        for i, s in enumerate(self.stages[self.row_local:], start=self.row_local):
            if s.kind in ("filter", "let", "columns"):
                out = []
                for r in rows:
                    ctx = _Ctx("post" if s.kind == "filter" else s.kind, strict)
                    if s.kind == "filter":
                        if s.whole_bare:
                            raise Unsupported("a bare-name filter after a reshape is a text search of `message`")
                        if _bool(s.expr, r, ctx):
                            out.append(r)
                    elif s.kind == "let":
                        r = dict(r)
                        for name, e in s.items:
                            r[name] = _eval(e, r, ctx)
                        out.append(r)
                    else:
                        out.append({name: _eval(e, r, ctx) for name, e in s.items})
                rows = out
            elif s.kind == "group":
                rows = _group(rows, s, strict)
                strict = True
            elif s.kind == "sort":
                for name, desc in reversed(s.sort):
                    rows = sorted(rows, key=lambda r, n=name: _sort_key(r.get(n)), reverse=desc)
            elif s.kind == "limit":
                rows = rows[:s.limit]
        return rows

    def run(self, rows: list[dict], initial: bool = True) -> list[dict]:
        return self.rest(self.prefix(rows, initial))


def _sort_key(v):
    if v is None:
        return (0, 0, "")
    n = _num(v, strict=True)
    if n is not None:
        return (1, n, "")
    return (2, 0, _s(v))


def _group(rows: list[dict], st: Stage, strict: bool) -> list[dict]:
    groups: dict[tuple, list] = {}
    order: list[tuple] = []
    key_names = [k for k, _ in st.keys]
    for r in rows:
        kv = []
        for _, spec in st.keys:
            if isinstance(spec, tuple):
                ts = parse_ts(_eval(spec[1], r, _Ctx("group", strict)))
                width = _bucket_ns(_eval(spec[2], r, _Ctx("group", strict)))
                kv.append(None if ts is None else ts - ts % width)
            else:
                kv.append(_eval(spec, r, _Ctx("group", strict)))
        key = tuple(_hashable(x) for x in kv)
        if key not in groups:
            groups[key] = [kv, []]
            order.append(key)
        groups[key][1].append(r)
    out = []
    for key in order:
        kv, members = groups[key]
        row = dict(zip(key_names, kv))
        for name, fn, args in st.aggs:
            row[name] = _aggregate(fn, args, members, strict)
        out.append(row)
    return out


def _hashable(v):
    if isinstance(v, list):
        return tuple(_hashable(x) for x in v)
    if isinstance(v, float) and v.is_integer():
        return int(v)
    return v


def _aggregate(fn: str, args: list[Node], rows: list[dict], strict: bool):
    ctx = _Ctx("group", strict)
    if fn == "count":
        if not args:
            return len(rows)
        return sum(1 for r in rows if (lambda v: v is not None and v is not False)(_eval(args[0], r, ctx)))
    vals = [_eval(args[0], r, ctx) for r in rows] if args else []
    if fn == "estimate_distinct":
        return len({_hashable(v) for v in vals if v is not None})
    if fn in ("array_agg_distinct", "array_agg"):
        cap = int(_num(_eval(args[1], rows[0], ctx)) or 0) if len(args) > 1 and rows else None
        seen, out = set(), []
        for v in vals:
            if v is None:
                continue
            if fn == "array_agg_distinct":
                h = _hashable(v)
                if h in seen:
                    continue
                seen.add(h)
            out.append(v)
            if cap and len(out) >= cap:
                break
        return out
    if fn == "any":
        return any(_truthy(v) for v in vals)
    present = [v for v in vals if v is not None]
    if fn in ("min", "max"):
        if not present:
            return None
        nums = [_num(v, strict=True) for v in present]
        if all(n is not None for n in nums):
            return min(nums) if fn == "min" else max(nums)
        return (min if fn == "min" else max)(present, key=_sort_key)
    nums = [_num(v) for v in present]
    if any(n is None for n in nums):
        return float("nan")  # a text value makes sum/avg NaN on the tenant
    if fn == "sum":
        return sum(nums) if nums else 0
    if fn == "avg":
        return sum(nums) / len(nums) if nums else None
    raise Unsupported(f"aggregate {fn}")


# ----------------------------------------------------------------------------- convenience

def compile_query(q: str) -> Compiled:
    return Compiled(q)


def run_query(q: str, rows: list[dict], initial: bool = True) -> list[dict]:
    return Compiled(q).run(rows, initial=initial)


def field_refs(q: str) -> set[str]:
    return Compiled(q).fields()
