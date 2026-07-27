"""Engine-1 triage: rank scanned plugins by attack surface into 3 manual-review
tiers so Claude's deep-read (engine 1) is spent where the surface actually is.

  Tier 1  (full read)        widest / most dangerous surface — read the whole
                             entrypoint->sink flow + auth boundary + logic.
  Tier 2  (flow-slice read)  moderate surface — read each sink/authz candidate as
                             a slice (entrypoint -> sanitize -> sink -> guard),
                             NOT whole files and NOT the bare sink line.
  Tier 3  (recon only)       low surface — trust the automated pass, but SPOT-CHECK
                             any authz(BAC) or dataflow-solo hits: those are the
                             classes the sink/taint map structurally cannot judge.

Scoring is deliberately weighted toward the classes automation is *worst* at
judging (missing-authorization, interprocedural / 2nd-order taint) so a real BAC
with few injection candidates is never buried in Tier 3 by a low candidate count.

⭐ 2026-07-27 user directive: authorization bugs are fine, but the round must also
hunt the *unauthenticated high-impact injection* classes — SSRF / XSS / SQLi /
RCE / file upload. The weights below were re-balanced for that: high-risk
injection sinks now sit at PARITY with authz (3.0, was 2.0), the unauthenticated
bonus roughly doubled (2.5, was 1.5), and an extra bonus stacks when a candidate
is BOTH unauth-reachable AND one of those five classes. XSS keeps a small
per-candidate weight (0.75) on purpose: every plugin has dozens of echo sinks, so
a large weight would let echo noise, not signal, decide the tier — an
unauthenticated XSS is instead lifted by the unauth bonuses. See
DIAGNOSIS_PROTOCOL.md "H. 미인증 고위험 클래스 우선".
"""
from __future__ import annotations

from .verifier import POSITIVE_VERDICTS

# injection/flow sink classes that widen the attack surface the most
_HIGH_RISK = {
    "sqli", "sql_injection", "ssrf", "lfi", "rfi", "path_traversal",
    "rce", "command_injection", "file_upload", "upload", "arbitrary_file",
    "deserialize", "deserialization", "object_injection", "php_object_injection",
    "ssti", "xxe",
}

# The five classes the user asked to hunt explicitly (2026-07-27). Subset of
# _HIGH_RISK plus xss, which is not "high risk" per-candidate but IS a real
# submittable when it is reachable unauthenticated.
_CRITICAL = {
    "ssrf", "xss", "sqli", "sql_injection", "rce", "command_injection",
    "file_upload", "upload", "arbitrary_file",
}

# Patchstack accepts these three with NO extra qualifier (POC_FORMAT.md §3-3).
# Every other accepted type carries a condition automation cannot evaluate —
# "full control over path AND extension", "sensitive objects such as API keys",
# "contributor access or higher", "site-wide stored XSS" — so weighting those
# classes here would only add noise. These three are the ones where the class
# alone already decides eligibility, so they get a small nudge.
# Deliberately small: the user's instruction is "이왕이면 … 어느 정도 중요시",
# i.e. a tie-breaker, NOT a filter. Order/attachment/payment bugs stay in scope
# and keep going to WPScan — see DIAGNOSIS_PROTOCOL.md §H-7.
_VDP_UNCONDITIONAL = {
    "sqli", "sql_injection", "rce", "command_injection",
    "deserialize", "deserialization", "object_injection", "php_object_injection",
}

# per-candidate weights (higher = pull the plugin up into a deeper tier)
_W_CONFIRMED = 8.0   # already dynamically confirmed — always outranks a candidate
_W_AUTHZ     = 3.0   # authz_review / broken-access-control — taint-blind, real-bug heavy
_W_HIGH      = 3.0   # high-risk injection sink candidate (parity with authz, 2026-07-27)
_W_DATAFLOW  = 2.5   # interprocedural / 2nd-order solo hit — sink-map-blind flow
_W_XSS       = 0.75  # echo-family: noisy per candidate, so it leans on _B_UNAUTH*
_W_OTHER     = 0.5   # any other positive candidate (open_redirect/needs_review/…)

# ADDITIVE bonuses (not replacement buckets) for a candidate that precision.py
# resolved to an unauthenticated / open-REST entry point. They re-rank *within*
# the existing weighting, so unauth-reachable surface floats up without erasing
# the authenticated classes that produced most confirmed findings so far.
_B_UNAUTH = 2.5
# stacks on top when that unauth-reachable candidate is also one of the five
# classes above — i.e. exactly the "unauthenticated SSRF/XSS/SQLi/RCE/upload"
# profile this project is now prioritising.
_B_UNAUTH_CRITICAL = 1.5
# Small nudge for the three unconditionally VDP-eligible classes (2026-07-27).
# 1.0 keeps it a tie-breaker: it cannot promote a lone SQLi candidate over a
# genuine unauth BAC (3.0 + 2.5), which is what we actually keep confirming.
_B_VDP = 1.0

DEFAULT_K1 = 5       # top-K1 (surface>0) -> Tier 1 (full read)
DEFAULT_K2 = 10      # next-K2 (surface>0) -> Tier 2 (flow-slice read)

TIER_LABEL = {
    1: "full read (flow + auth boundary + logic)",
    2: "flow-slice read (entrypoint->sanitize->sink->guard)",
    3: "recon only (spot-check authz/dataflow solo hits)",
}


def is_unauth(vf) -> bool:
    """True if precision.py resolved this candidate's entry point to an
    unauthenticated / open-REST boundary (tag written into `rationale`)."""
    r = getattr(vf, "rationale", "") or ""
    return "entry=unauth" in r or "entry=rest-open" in r


def surface(vfs: list) -> tuple[float, dict]:
    """Attack-surface score + signal breakdown from one plugin's verified findings.

    Each positive candidate is counted once, into the heaviest bucket it matches
    (confirmed > authz > dataflow-solo > high-risk sink > other)."""
    pos = [v for v in vfs if getattr(v, "verdict", "") in POSITIVE_VERDICTS]
    sig = {"authz": 0, "dataflow": 0, "high_risk": 0, "confirmed": 0,
           "xss": 0, "other": 0, "unauth": 0, "unauth_critical": 0,
           "vdp": 0, "total": len(pos)}
    for v in pos:
        cls = (getattr(v, "vuln_class", "") or "").lower()
        verdict = getattr(v, "verdict", "")
        if verdict == "confirmed":
            sig["confirmed"] += 1
        elif verdict == "authz_review":
            sig["authz"] += 1
        elif verdict == "likely_true_positive_dataflow":
            sig["dataflow"] += 1
        elif cls in _HIGH_RISK:
            sig["high_risk"] += 1
        elif cls == "xss":
            sig["xss"] += 1
        else:
            sig["other"] += 1
        if cls in _VDP_UNCONDITIONAL:
            sig["vdp"] += 1
        if is_unauth(v):
            sig["unauth"] += 1
            if cls in _CRITICAL:
                sig["unauth_critical"] += 1
    score = (sig["confirmed"] * _W_CONFIRMED
             + sig["authz"] * _W_AUTHZ
             + sig["dataflow"] * _W_DATAFLOW
             + sig["high_risk"] * _W_HIGH
             + sig["xss"] * _W_XSS
             + sig["other"] * _W_OTHER
             + sig["unauth"] * _B_UNAUTH
             + sig["unauth_critical"] * _B_UNAUTH_CRITICAL
             + sig["vdp"] * _B_VDP)
    return round(score, 2), sig


def assign_tiers(results: list[dict], k1: int = DEFAULT_K1,
                 k2: int = DEFAULT_K2) -> list[dict]:
    """Annotate each bulk result with surface score + review tier; return sorted
    by surface desc.

    Rank-based buckets (counts stay ~k1 / ~k2 / rest as intended) with a floor: a
    plugin with zero surface is ALWAYS Tier 3, never promoted to fill a quota.
    Each result should carry 'vfs' (missing -> treated as zero surface)."""
    for r in results:
        r["surface_score"], r["surface"] = surface(r.get("vfs") or [])
    ranked = sorted(results, key=lambda r: (-r.get("surface_score", 0.0),
                                            r.get("slug", "")))
    n1 = n2 = 0
    for r in ranked:
        if r.get("surface_score", 0.0) <= 0:
            r["tier"] = 3
        elif n1 < k1:
            r["tier"] = 1
            n1 += 1
        elif n2 < k2:
            r["tier"] = 2
            n2 += 1
        else:
            r["tier"] = 3
    return ranked


def _sig_str(sig: dict) -> str:
    parts = [f"{k}={sig[k]}" for k in
             ("confirmed", "authz", "dataflow", "high_risk", "xss",
              "unauth", "unauth_critical", "vdp", "other") if sig.get(k)]
    return ", ".join(parts) or "none"


def review_plan_md(results: list[dict]) -> list[str]:
    """Markdown lines: an engine-1 manual-review plan grouped by tier."""
    by: dict[int, list[dict]] = {1: [], 2: [], 3: []}
    for r in results:
        by[r.get("tier", 3)].append(r)
    lines = ["## Review plan (engine-1 manual)", ""]
    for t in (1, 2, 3):
        group = sorted(by[t], key=lambda r: -r.get("surface_score", 0.0))
        lines.append(f"**Tier {t} — {TIER_LABEL[t]}** ({len(group)})")
        if t == 3:
            flagged = [r for r in group
                       if r.get("surface", {}).get("authz")
                       or r.get("surface", {}).get("dataflow")
                       or r.get("surface", {}).get("unauth")]
            if flagged:
                lines.append("- spot-check (authz/dataflow/unauth-entry hits): "
                             + ", ".join(f"`{r['slug']}`" for r in flagged))
            lines.append(f"- remaining {len(group) - len(flagged)} plugin(s): recon only")
        elif not group:
            lines.append("- (none)")
        else:
            for r in group:
                lines.append(f"- `{r['slug']}` v{r.get('version','')} — "
                             f"surface {r.get('surface_score', 0)} "
                             f"({_sig_str(r.get('surface', {}))})")
        lines.append("")
    return lines
