"""Engine 1b (DATAFLOW): interprocedural, multi-hop PHP taint.

This is the Tier-2 upgrade over `scanner.py`. Where engine 1 is single-line
(`$x = $_GET['a']` then a sink referencing `$x` *on the same file*), this engine
models real flow that the regex pass structurally cannot see:

  * multi-hop assignments      $a = $_GET['x']; $b = $a; $c = "p".$b; sink($c);
  * string concat / interp     any tainted operand taints the whole expression
  * array-element taint        $arr['k'] = $_GET['x']  -> $arr considered tainted
  * INTERPROCEDURAL            foo($_GET['x']); function foo($p){ sink($p); }
                               (tainted argument -> callee parameter, fixpoint over
                               the whole-plugin call graph)
  * SECOND-ORDER (Tier 3)      update_option('k', $tainted) ... later
                               $v = get_option('k'); sink($v)   (stored -> read)

It is NOT a full PHP parser — it is a lightweight statement/dataflow model
(honest framing per the project's honesty principle). It OVER-approximates on
purpose (high recall); precision comes from cross-verification (semgrep +
manual) and the precision layer, exactly like engine 1. A `custom-df` hit that
NO other engine corroborates is still valuable: it is the interprocedural flow
the single-line pass provably cannot reach, so it gets its own verdict
(`likely_true_positive_dataflow`).

PERFORMANCE: every statement is parsed to a token model ONCE at load time; the
call-graph / taint fixpoints then propagate over cheap SET operations (no regex
in the hot loop). Bounded for bulk runs by the caps below.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from . import rules, difffmt
from .models import Finding

# ------------------------------------------------------------------- bounds
MAX_FUNCS = 6000          # per plugin; giant vendored trees are skipped anyway
MAX_BODY = 20000          # chars; skip pathological minified/generated bodies
INTERPROC_ITERS = 5       # call-graph taint fixpoint passes
INTRA_ITERS = 8           # per-function assignment fixpoint passes (set ops -> cheap)

_SKIP_DIRS = {"vendor", "vendor_prefixed", "node_modules", "tests", "test",
              "__tests__", "build", "dist", "third-party", "thirdparty", "libs"}

# ------------------------------------------------------------------- regexes
_FUNC_HEADER = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)")
_PARAM = re.compile(r"\$(\w+)")
_ASSIGN = re.compile(r"^\s*\$(\w+)\s*(?:\[[^\]]*\])?\s*(?:\.)?=(?!=)\s*(.+?);?\s*$")
_VARS = re.compile(r"\$(\w+)")
_COMMENT = ("//", "#", "*", "/*")

# persistent-store writes/reads for the second-order pass (literal key only)
_STORE_WRITE = re.compile(
    r"\b(?:update_option|add_option)\s*\(\s*['\"]([\w:\-./]+)['\"]\s*,\s*(.+?)\)"
    r"|\b(?:update_post_meta|add_post_meta|update_user_meta|add_user_meta)\s*"
    r"\(\s*[^,]+,\s*['\"]([\w:\-./]+)['\"]\s*,\s*(.+?)\)")
_STORE_READ = re.compile(
    r"\b(?:get_option|get_post_meta|get_user_meta)\s*\(\s*"
    r"(?:[^,]+,\s*)?['\"]([\w:\-./]+)['\"]")

# a call to a (potentially plugin-defined) function: name( ... )
_CALL = re.compile(r"(?<![\w$>])(\w+)\s*\(")

# combined sink regex for fast pre-filtering (which lines are worth modelling)
_ANY_SINK = re.compile("|".join(rx for lst in rules.SINKS.values() for _, rx in lst))
# precompiled per-class sinks (skip the sqli 'wpdb->prepare' fix, never a sink)
_SINKS_COMPILED = {
    vclass: [(name, re.compile(rx)) for name, rx in lst
             if not (vclass == "sqli" and name == "wpdb->prepare")]
    for vclass, lst in rules.SINKS.items()
}


@lru_cache(maxsize=4096)
def _san_any(expr: str) -> bool:
    return any(rx.search(expr) for rx in rules.SANITIZER_RE.values())


@lru_cache(maxsize=8192)
def _meta(expr: str):
    """(referenced $var names, has_direct_source, {store-read keys})."""
    refs = frozenset(_VARS.findall(expr))
    has_src = bool(rules.SOURCE_RE.search(expr))
    keys = frozenset(m.group(1) for m in _STORE_READ.finditer(expr))
    return refs, has_src, keys


def _tainted_expr(refs, has_src, keys, tainted: set, stored: set) -> bool:
    return has_src or bool(keys & stored) or bool(refs & tainted)


# ------------------------------------------------------------------- model
class Func:
    """A function pre-parsed into a cheap token/statement model."""
    __slots__ = ("name", "params", "file", "assigns", "calls", "writes",
                 "sinks", "read_keys")

    def __init__(self, name, params, file):
        self.name = name
        self.params = params
        self.file = file
        # assigns: list[(var, refs, has_src, keys, sanitized)]
        self.assigns: list = []
        # calls: list[(callee, [ (refs,has_src,keys) per arg ])]
        self.calls: list = []
        # writes: list[(key, refs, has_src, keys)]
        self.writes: list = []
        # sinks: list[(line, raw, vclass, sink_name, refs, has_src, keys)]
        self.sinks: list = []
        self.read_keys: set = set()


def _iter_php(root: Path):
    for p in root.rglob("*.php"):
        if {x.lower() for x in p.parts} & _SKIP_DIRS:
            continue
        yield p


def _is_comment(line: str) -> bool:
    return line.lstrip().startswith(_COMMENT)


def _split_args(argstr: str) -> list[str]:
    """Top-level comma split respecting (), [], and quotes."""
    args, depth, buf, quote = [], 0, [], ""
    for ch in argstr:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch in "([":
            depth += 1
            buf.append(ch)
        elif ch in ")]":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        args.append("".join(buf).strip())
    return args


def _balanced(line: str, open_idx: int) -> str | None:
    depth, quote = 0, ""
    for i in range(open_idx, len(line)):
        ch = line[i]
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return line[open_idx + 1:i]
    return None


def _parse_body(func: Func, lines: list[tuple[int, str]], known_callees: set[str]):
    for ln, raw in lines:
        if _is_comment(raw):
            continue

        am = _ASSIGN.match(raw)
        if am:
            var, rhs = am.group(1), am.group(2)
            refs, has_src, keys = _meta(rhs)
            func.assigns.append((var, refs, has_src, keys, _san_any(rhs)))

        # sink candidate lines (pre-filter with the combined regex)
        if _ANY_SINK.search(raw):
            meta = None
            for vclass, sink_list in _SINKS_COMPILED.items():
                for sink_name, sink_rx in sink_list:
                    if sink_rx.search(raw):
                        if meta is None:
                            meta = _meta(raw)
                        func.sinks.append((ln, raw.strip(), vclass, sink_name,
                                           meta[0], meta[1], meta[2]))

        # interprocedural call sites (only to plugin-defined callees)
        for cm in _CALL.finditer(raw):
            callee = cm.group(1)
            if callee not in known_callees:
                continue
            argstr = _balanced(raw, cm.end() - 1)
            if argstr is None:
                continue
            argmeta = [_meta(a) for a in _split_args(argstr)]
            func.calls.append((callee, argmeta))

        # second-order writes
        for wm in _STORE_WRITE.finditer(raw):
            key = wm.group(1) or wm.group(3)
            val = wm.group(2) or wm.group(4) or ""
            if key:
                refs, has_src, keys = _meta(val)
                func.writes.append((key, refs, has_src, keys))

        # any store-read key (for the second-order flag on a finding)
        for rm in _STORE_READ.finditer(raw):
            func.read_keys.add(rm.group(1))


def _functions_in_text(text: str, rel: str) -> list[tuple[Func, list]]:
    """Return [(Func-shell, body_lines)] — parsing of bodies is deferred until the
    global callee set is known (so call sites only record plugin-defined callees)."""
    out = []
    for m in _FUNC_HEADER.finditer(text):
        name = m.group(1)
        params = _PARAM.findall(m.group(2))
        i = text.find("{", m.end())
        if i == -1:
            continue
        depth, j, n = 0, i, len(text)
        while j < n:
            c = text[j]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        body = text[i:j + 1]
        if len(body) > MAX_BODY:
            continue
        start_line = text.count("\n", 0, i) + 1
        blines = [(start_line + k, ln) for k, ln in enumerate(body.splitlines())]
        out.append((Func(name, params, rel), blines))
    return out


# ------------------------------------------------------------------- analysis
def _intra_taint(func: Func, tainted_params: set, stored: set) -> set:
    """Fixpoint over precomputed assignments (pure set ops)."""
    tainted = set(tainted_params)
    for _ in range(INTRA_ITERS):
        changed = False
        for var, refs, has_src, keys, san in func.assigns:
            if _tainted_expr(refs, has_src, keys, tainted, stored):
                if san:
                    if var in tainted:
                        tainted.discard(var); changed = True
                elif var not in tainted:
                    tainted.add(var); changed = True
        if not changed:
            break
    return tainted


def scan_tree(root: Path, plugin: str, version: str) -> list[Finding]:
    """Whole-plugin interprocedural + second-order taint. Returns Findings with
    engine='custom-df'."""
    root = Path(root)
    shells: list[tuple[Func, list]] = []
    for php in _iter_php(root):
        try:
            text = php.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        rel = str(php.relative_to(root)).replace("\\", "/")
        shells.extend(_functions_in_text(text, rel))
        if len(shells) >= MAX_FUNCS:
            break

    known = {f.name for f, _ in shells}
    param_of = {f.name: f.params for f, _ in shells}
    for f, blines in shells:
        _parse_body(f, blines, known)
    funcs = [f for f, _ in shells]

    def _run(stored: set):
        tainted_pp: dict[str, set] = {}
        writes_keys: set = set()
        # interprocedural fixpoint: propagate tainted params across the call graph
        for _ in range(INTERPROC_ITERS):
            new = False
            for f in funcs:
                tainted = _intra_taint(f, tainted_pp.get(f.name, set()), stored)
                for callee, argmeta in f.calls:
                    cps = param_of.get(callee, [])
                    for idx, (refs, has_src, keys) in enumerate(argmeta):
                        if idx >= len(cps):
                            break
                        if _tainted_expr(refs, has_src, keys, tainted, stored):
                            s = tainted_pp.setdefault(callee, set())
                            if cps[idx] not in s:
                                s.add(cps[idx]); new = True
                for key, refs, has_src, keys in f.writes:
                    if _tainted_expr(refs, has_src, keys, tainted, stored):
                        writes_keys.add(key)
            if not new:
                break
        # emit pass with converged taint
        out: list[Finding] = []
        for f in funcs:
            tainted = _intra_taint(f, tainted_pp.get(f.name, set()), stored)
            tparams = tainted_pp.get(f.name, set())
            second = bool(f.read_keys & stored)
            for ln, raw, vclass, sink_name, refs, has_src, keys in f.sinks:
                if not _tainted_expr(refs, has_src, keys, tainted, stored):
                    continue
                san_rx = rules.SANITIZER_RE.get(vclass)
                if san_rx and san_rx.search(raw):
                    continue
                out.append(_mk_finding(f, ln, raw, vclass, sink_name, tparams, second))
        return out, writes_keys

    first, tainted_writes = _run(set())
    second = first
    if tainted_writes:
        second, _ = _run(tainted_writes)

    merged: dict[tuple, Finding] = {}
    for f in first + second:
        f.plugin, f.version = plugin, version
        merged[(f.file, f.line, f.vuln_class, f.sink)] = f
    return list(merged.values())


def _mk_finding(func: Func, ln: int, raw: str, vclass: str, sink_name: str,
                tparams: set, second_order: bool) -> Finding:
    via = []
    if tparams:
        via.append(f"interprocedural (param ${'/$'.join(sorted(tparams))})")
    if second_order:
        via.append("second-order stored->read")
    flow = "; ".join(via) if via else "multi-hop"
    msrc = rules.SOURCE_RE.search(raw)
    return Finding(
        plugin="", version="", file=func.file, line=ln, vuln_class=vclass,
        engine="custom-df", sink=sink_name, source=msrc.group(0) if msrc else "",
        code=raw.strip(), sanitized=False, guards=[],
        severity_hint=rules.SEVERITY_HINT.get(vclass, "info"),
        message=f"{vclass.upper()} candidate via dataflow [{flow}]: taint reaches {sink_name}",
        diff=difffmt.unified(func.file, ln, raw, vclass),
    )
