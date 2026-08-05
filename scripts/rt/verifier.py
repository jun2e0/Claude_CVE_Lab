"""Engine 3 (CONFIRMATION) + cross-verification.

Combines the MAIN engine (custom taint) and the SECONDARY engine (semgrep) into
a single verdict per issue, so every candidate is judged by >=2 independent
methods. Optional dynamic PoC probes against the LOCAL Docker target confirm
true positives.

Verdicts:
  confirmed                       dynamic PoC succeeded (true positive, proven)
  likely_true_positive            >=2 independent engines agree, no auth guard
  likely_true_positive_semgrep    semgrep taint flagged it (interprocedural), others missed
  likely_true_positive_dataflow   custom dataflow engine (interprocedural/2nd-order) flagged
                                  it alone — a flow the single-line pass cannot reach
  inconclusive_authgated          real sink but behind nonce/capability (CSRF/privesc angle)
  needs_review                    single-engine (custom-only) regex hit, unconfirmed
  likely_false_positive           sanitizer on the taint path / engines disagree toward safe
"""
from __future__ import annotations

import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from typing import Any

from . import config, difffmt
from .models import Finding

LINE_TOLERANCE = 3

POSITIVE_VERDICTS = {
    "confirmed",
    "likely_true_positive",
    "likely_true_positive_semgrep",
    "likely_true_positive_dataflow",   # engine 1b (interprocedural/2nd-order taint)
    "inconclusive_authgated",
    "needs_review",
    "authz_review",          # engine 4 (access-control auditor)
    "axis_review",           # engine 7 (VDP-class axes)
    "sweep_review",          # engine 8 (entry-point sweep: unguarded + sensitive)
}

CONFIDENCE = {
    "confirmed": "high",
    "likely_true_positive": "high",
    "likely_true_positive_semgrep": "medium",
    "likely_true_positive_dataflow": "medium",
    "inconclusive_authgated": "medium",
    "needs_review": "medium",
    "authz_review": "medium",
    "axis_review": "medium",
    "sweep_review": "medium",
    "likely_false_positive": "low",
}


@dataclass
class VerifiedFinding:
    plugin: str
    version: str
    file: str
    line: int
    vuln_class: str
    sink: str
    code: str
    engines: list[str]
    agreement: bool
    guards: list[str]
    verdict: str
    confidence: str
    rationale: str
    severity_hint: str
    diff: str
    verification: list[dict] = field(default_factory=list)
    dynamic: dict | None = None
    source: str = ""
    rule_id: str = ""

    def fingerprint(self) -> str:
        from .models import Finding as _F
        return _F(
            plugin=self.plugin, version=self.version, file=self.file, line=self.line,
            vuln_class=self.vuln_class, engine="", sink=self.sink, source="",
            code="", sanitized=False,
        ).fingerprint()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _cluster(custom: list[Finding], semgrep: list[Finding],
             dataflow: list[Finding] | None = None) -> list[list[Finding]]:
    """Correlate the engines WITHOUT merging same-engine findings.

    Each custom (engine-1) finding seeds its own cluster. Each secondary finding
    (engine-2 semgrep, engine-1b dataflow) attaches to the nearest EXISTING
    cluster of the same file+class within LINE_TOLERANCE (corroboration);
    otherwise it starts a new standalone cluster (so a semgrep-only and a
    dataflow-only hit at the same spot still merge). Distinct adjacent sinks stay
    separate so an FP next to a TP is not swallowed.
    """
    clusters: list[list[Finding]] = [[f] for f in custom]

    for sf in list(semgrep) + list(dataflow or []):
        best = None
        best_dist = LINE_TOLERANCE + 1
        for cc in clusters:
            cf = cc[0]
            if cf.file == sf.file and cf.vuln_class == sf.vuln_class:
                d = abs(cf.line - sf.line)
                if d < best_dist:
                    best, best_dist = cc, d
        if best is not None:
            best.append(sf)
        else:
            clusters.append([sf])
    return clusters


def cross_verify(
    custom: list[Finding],
    semgrep: list[Finding],
    dataflow: list[Finding] | None = None,
) -> list[VerifiedFinding]:
    """Correlate the static engines (custom taint + semgrep + custom dataflow)
    into per-issue verdicts. `dataflow` (engine 1b) is interprocedural/second-
    order taint: a hit there is a real flow the single-line engine can't reach."""
    clusters = _cluster(custom, semgrep, dataflow)
    out: list[VerifiedFinding] = []

    for group in clusters:
        engines = sorted({f.engine for f in group})
        has_custom = "custom" in engines
        has_semgrep = "semgrep" in engines
        has_dataflow = "custom-df" in engines
        n_engines = sum([has_custom, has_semgrep, has_dataflow])
        agreement = n_engines >= 2

        # prefer a custom finding as primary (carries diff/source); else df; else semgrep
        primary = next((f for f in group if f.engine == "custom"),
                       next((f for f in group if f.engine == "custom-df"), group[0]))
        diff = primary.diff or difffmt.unified(
            primary.file, primary.line, primary.code, primary.vuln_class
        )
        guards = sorted({g for f in group for g in f.guards})
        # taint-precise engines (semgrep, dataflow): if either flagged, the
        # sanitizer (if any) is NOT on the taint path -> treat as not-sanitized.
        custom_sanitized = any(f.engine == "custom" and f.sanitized for f in group)
        sanitized = custom_sanitized and not has_semgrep and not has_dataflow

        auth_gated = ("capability" in guards) or ("nonce" in guards)
        df_note = next((f.message for f in group if f.engine == "custom-df"), "")

        methods = [
            {"method": "engine1_custom_taint",
             "result": "hit" if has_custom else "miss",
             "sanitizer_on_line": custom_sanitized, "guards": guards},
            {"method": "engine2_semgrep_taint",
             "result": "hit" if has_semgrep else "miss"},
            {"method": "engine1b_dataflow_taint",
             "result": "hit" if has_dataflow else "miss",
             "detail": df_note},
        ]

        if sanitized:
            verdict = "likely_false_positive"
            rationale = "Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow."
        elif agreement:
            if auth_gated:
                verdict = "inconclusive_authgated"
                rationale = f"{n_engines} engines agree input reaches {primary.sink}, but the code path is guarded ({', '.join(guards)}); exploitability likely needs CSRF/privilege context."
            else:
                verdict = "likely_true_positive"
                which = ", ".join(engines)
                rationale = f"{n_engines} independent engines ({which}) agree tainted input reaches {primary.sink} with no sanitizer/guard on the path."
                if has_dataflow and df_note:
                    rationale += f" Dataflow: {df_note}"
        elif has_dataflow and not has_custom and not has_semgrep:
            verdict = "likely_true_positive_dataflow"
            rationale = ("Interprocedural/second-order dataflow flagged this; the single-line custom "
                         "pass and semgrep did not. This is exactly the cross-function flow the regex "
                         "engine cannot model. " + (df_note or "")).strip()
        elif has_semgrep and not has_custom:
            verdict = "likely_true_positive_semgrep"
            rationale = "Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review."
        else:  # custom only
            if auth_gated:
                verdict = "inconclusive_authgated"
                rationale = f"Custom engine only; sink is behind guards ({', '.join(guards)}). Needs second-engine or dynamic confirmation."
            else:
                verdict = "needs_review"
                rationale = "Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive."

        out.append(
            VerifiedFinding(
                plugin=primary.plugin,
                version=primary.version,
                file=primary.file,
                line=primary.line,
                vuln_class=primary.vuln_class,
                sink=primary.sink,
                code=primary.code,
                engines=engines,
                agreement=agreement,
                guards=guards,
                verdict=verdict,
                confidence=CONFIDENCE[verdict],
                rationale=rationale,
                severity_hint=primary.severity_hint,
                diff=diff,
                verification=methods,
                source=primary.source,
                rule_id=next((f.rule_id for f in group if f.rule_id), ""),
            )
        )

    # rank: confirmed/high first
    order = {v: i for i, v in enumerate(
        ["confirmed", "likely_true_positive", "likely_true_positive_semgrep",
         "likely_true_positive_dataflow", "inconclusive_authgated", "authz_review",
         "needs_review", "likely_false_positive"]
    )}
    out.sort(key=lambda v: (order.get(v.verdict, 99), v.file, v.line))
    return out


def authz_to_verified(findings: list[Finding]) -> list[VerifiedFinding]:
    """Wrap engine-4 (authz auditor) findings as verified candidates for review."""
    out: list[VerifiedFinding] = []
    for f in findings:
        out.append(VerifiedFinding(
            plugin=f.plugin, version=f.version, file=f.file, line=f.line,
            vuln_class=f.vuln_class, sink=f.sink, code=f.code,
            engines=[f.engine], agreement=False, guards=f.guards,
            verdict="authz_review", confidence=CONFIDENCE["authz_review"],
            rationale=f.message, severity_hint=f.severity_hint, diff="",
            verification=[{"method": "engine4_authz", "result": "hit", "detail": f.message}],
            source=f.source,
        ))
    return out


def axes_to_verified(findings: list[Finding]) -> list[VerifiedFinding]:
    """Wrap engine-7 (VDP-class axes) rows as candidates for review.

    Only rows the axis itself starred arrive here, and they are HYPOTHESES (protocol G-4): the
    point of routing them through the KB is that coverage_reconcile then refuses to close a round
    while any of them is still unexplained.  Before this, axis output was printed and could be
    ignored without the gate noticing - which is how the round-4 and round-5 axes came to be
    forgotten between rounds."""
    out: list[VerifiedFinding] = []
    for f in findings:
        out.append(VerifiedFinding(
            plugin=f.plugin, version=f.version, file=f.file, line=f.line,
            vuln_class=f.vuln_class, sink=f.sink, code=f.code,
            engines=[f.engine], agreement=False, guards=f.guards,
            verdict="axis_review", confidence=CONFIDENCE["axis_review"],
            rationale=f.message, severity_hint=f.severity_hint, diff="",
            verification=[{"method": "engine7_axes", "result": "hit", "detail": f.message}],
            source=f.source, rule_id=f.rule_id,
        ))
    return out


def sweep_to_verified(stats: dict, plugin: str, version: str) -> list[VerifiedFinding]:
    """Wrap engine-8 (entry-point sweep) rows that clear the §H-7 bar as candidates.

    Only ONE shape is promoted: an entry point with no guard that reaches a sensitive object
    (API key / secret / password hash / backup). That is exactly Patchstack's Broken Access
    Control condition, and it is the row that decides venue.

    Everything else the sweep sees - guarded handlers, plain unguarded handlers, nonce-only nopriv
    entry points - stays in the sweep record as coverage evidence rather than becoming a work item.
    Promoting all of it would bury the qualifying rows, which is the same reasoning that limits
    engine 7 to starred rows.

    These are HYPOTHESES (protocol G-4): the sweep cannot tell whether the credential actually
    reaches the response, only that the handler touches one. Reading it is still manual.
    """
    out: list[VerifiedFinding] = []
    for hook, fn, label, was_guarded in stats.get("sensitive", []):
        if was_guarded:
            continue
        where = next((w for h, f2, w, _ln in stats.get("open", []) if f2 == fn), "")
        line = next((ln for h, f2, _w, ln in stats.get("open", []) if f2 == fn), 0)
        out.append(VerifiedFinding(
            plugin=plugin, version=version, file=where or "?", line=int(line or 0),
            vuln_class="broken_access_control", sink=f"{hook} -> {fn}", code="",
            engines=["sweep"], agreement=False,
            guards=["guard:NONE"],
            verdict="sweep_review", confidence=CONFIDENCE["sweep_review"],
            rationale=(f"engine8 sweep: entry point {hook} reaches {fn}() with NO authorization "
                       f"guard, and that path touches {label}. §H-7: an unguarded entry point "
                       f"reaching a credential/hash/backup is the shape Patchstack accepts as BAC "
                       f"- but 'with demonstrated impact' is a MANUAL call, so read it and prove "
                       f"the value actually reaches the response before reporting."),
            severity_hint="high", diff="",
            verification=[{"method": "engine8_sweep", "result": "hit",
                           "detail": f"{hook} -> {fn} reaches {label}, no guard within depth"}],
            source=hook, rule_id="sweep/sensitive",
        ))
    return out


# ---------------------------------------------------------------------------
# Dynamic probes (engine 3) — LOCAL DOCKER TARGET ONLY.
# ---------------------------------------------------------------------------
def _assert_local(url: str) -> None:
    host = urllib.parse.urlparse(url).hostname or ""
    if host not in ("localhost", "127.0.0.1", "::1", "host.docker.internal"):
        raise ValueError(
            f"dynamic probes are restricted to the local Docker target; refusing host {host!r}"
        )


XSS_MARKER = "rtx9z1<svg/onload=alert(31337)>"


def probe_reflected_xss(url: str, param: str, method: str = "GET") -> dict:
    """Send a unique XSS marker and check for unescaped reflection. Local only."""
    _assert_local(url)
    result = {"method": "dynamic_reflected_xss", "param": param, "reflected": False,
              "evidence": "", "url": url}
    try:
        if method.upper() == "GET":
            q = urllib.parse.urlencode({param: XSS_MARKER})
            full = url + ("&" if "?" in url else "?") + q
            req = urllib.request.Request(full, headers={"User-Agent": config.USER_AGENT})
        else:
            data = urllib.parse.urlencode({param: XSS_MARKER}).encode()
            req = urllib.request.Request(url, data=data,
                                         headers={"User-Agent": config.USER_AGENT})
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = resp.read().decode("utf-8", "replace")
        if XSS_MARKER in body:
            result["reflected"] = True
            result["evidence"] = "unescaped marker reflected in response body"
        elif "onload=alert(31337)" in body:
            result["reflected"] = True
            result["evidence"] = "partial unescaped reflection"
    except Exception as e:  # noqa: BLE001
        result["error"] = str(e)
    return result


SQL_ERRORS = ("You have an error in your SQL syntax", "mysql_", "mysqli",
              "SQLSTATE", "Unclosed quotation", "quoted string not properly terminated")


def probe_sqli_error(url: str, param: str, method: str = "GET") -> dict:
    """Error-based SQLi probe: inject a single quote and look for SQL errors. Local only."""
    _assert_local(url)
    result = {"method": "dynamic_sqli_error", "param": param, "sql_error": False,
              "evidence": "", "url": url}
    try:
        payload = "'\"`)"
        if method.upper() == "GET":
            q = urllib.parse.urlencode({param: payload})
            full = url + ("&" if "?" in url else "?") + q
            req = urllib.request.Request(full, headers={"User-Agent": config.USER_AGENT})
        else:
            data = urllib.parse.urlencode({param: payload}).encode()
            req = urllib.request.Request(url, data=data,
                                         headers={"User-Agent": config.USER_AGENT})
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = resp.read().decode("utf-8", "replace")
        for sig in SQL_ERRORS:
            if sig.lower() in body.lower():
                result["sql_error"] = True
                result["evidence"] = f"SQL error signature in response: {sig!r}"
                break
    except Exception as e:  # noqa: BLE001
        result["error"] = str(e)
    return result


def apply_dynamic(vf: VerifiedFinding, dyn_result: dict) -> None:
    """Fold a dynamic probe result into a verified finding, upgrading verdict."""
    vf.dynamic = dyn_result
    vf.verification.append(dyn_result)
    confirmed = dyn_result.get("reflected") or dyn_result.get("sql_error")
    if confirmed:
        vf.verdict = "confirmed"
        vf.confidence = "high"
        vf.rationale += " Dynamic PoC against the local target CONFIRMED exploitability."
    else:
        vf.rationale += " Dynamic probe did not confirm (may need auth/nonce or a different entry point)."
