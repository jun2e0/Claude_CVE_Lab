"""Engine-1 triage: rank scanned plugins by attack surface into 3 manual-review
tiers so Claude's deep-read (engine 1) is spent where the surface actually is.

  Tier 1  (full read)        widest / most dangerous surface — read the whole
                             entrypoint->sink flow + auth boundary + logic.
  Tier 2  (flow-slice read)  moderate surface — read each sink/authz candidate as
                             a slice (entrypoint -> sanitize -> sink -> guard),
                             NOT whole files and NOT the bare sink line.
  (Tier 3 was "recon only". RETIRED 2026-07-30 - it produced 0 of the first 110 confirmed
   findings while consuming ~15 slots per round. Anything past the two read buckets is now
   reported as NOT COVERED, not as a tier.)

Scoring is deliberately weighted toward the classes automation is *worst* at
judging (missing-authorization, interprocedural / 2nd-order taint) so a real BAC
with few injection candidates is never buried below the read buckets by a low
candidate count.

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

⭐ 2026-08-11 user directive: "BAC 는 거의 VDP 에 해당하지 않으니, 저임팩트 BAC 에 쓰던
토큰·시간을 VDP 범위 클래스에 더 쓰게 해줘." Refined to hit only the *low-value* subset:
  Type A — an access-control candidate whose entry point precision.py POSITIVELY resolved to an
           AUTHENTICATED boundary (`entry=authed`) and whose class carries no named impact.
           This is the recurring nonce/capability-missing-on-a-login-gated-action FP class; it is
           rarely VDP-eligible. It is DEPRIORITISED (weight _W_AUTHZ_AUTHREQ, well below an
           injection sink) so it stops consuming read-budget the VDP classes want.
  Type B — unauth / rest-open reachable BAC, OR a BAC whose boundary is UNKNOWN (tagger could not
           resolve it), OR one that reaches a named-impact class (options_write/privesc/… still
           add _B_VDP_HIGH on top). These keep the full authz weight — they are this project's
           actual submission track record and the class automation is worst at.
engine4(authz) stays ON and still counts (weight > 0, still swept); only the review ORDER changed.
Deliberately conservative: we deprioritise ONLY what precision positively marked authenticated, so
a real unauth BAC the tagger missed (boundary=unknown) is NOT sunk. See DIAGNOSIS_PROTOCOL.md §H.
"""
from __future__ import annotations

from .verifier import POSITIVE_VERDICTS

# injection/flow sink classes that widen the attack surface the most
_HIGH_RISK = {
    "sqli", "sql_injection", "ssrf", "lfi", "rfi", "path_traversal",
    "rce", "command_injection", "file_upload", "upload", "arbitrary_file",
    "deserialize", "deserialization", "object_injection", "php_object_injection",
    "ssti", "xxe",
    # 2026-07-30: the VDP-accepted classes added to rules.py. Without these they fell into
    # "other" (0.5) and a candidate that hands out administrator scored below a stray echo.
    "privilege_escalation", "auth_bypass", "options_write", "file_delete", "plugin_install",
}

# The five classes the user asked to hunt explicitly (2026-07-27). Subset of
# _HIGH_RISK plus xss, which is not "high risk" per-candidate but IS a real
# submittable when it is reachable unauthenticated.
_CRITICAL = {
    "ssrf", "xss", "sqli", "sql_injection", "rce", "command_injection",
    "file_upload", "upload", "arbitrary_file",
    # 2026-07-30: unauthenticated reach turns each of these into a top-tier submittable
    # (auth bypass / privesc to admin / arbitrary options update are Wordfence High Threat).
    "auth_bypass", "privilege_escalation", "options_write", "file_delete", "plugin_install",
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

# ⭐ 2026-07-30: the user supplied the canonical Patchstack + Wordfence accepted-type lists
# (preserved verbatim in POC_FORMAT.md §3-3) and asked that the round weight them.
#
# WORDFENCE "HIGH THREAT" - the only tier accepted from >= 25 active installs, i.e. these stay
# submittable in bands where everything else needs 50,000. Getting one of these wrong in the
# review order costs more than any other misordering, so they carry the largest bonus.
# Only classes whose NAME ALONE already implies the impact belong here. Wordfence also lists
# "Arbitrary PHP File Upload or Read" and "Arbitrary PHP File Deletion" as High Threat, but both
# carry a condition automation cannot evaluate ("PHP file", "full control over path AND
# extension" at Patchstack) - and every plugin with a media feature calls wp_handle_upload(), so
# promoting the class would let noise pick the tier, which is the exact failure this module warns
# about above. Those two therefore sit in _VDP_ACCEPTED as a tie-breaker instead.
_VDP_HIGH_THREAT = {
    "auth_bypass", "privilege_escalation", "options_write",
    "rce", "command_injection",
    "plugin_install",                            # installs/activates attacker-chosen code
}
_B_VDP_HIGH = 3.0

# Accepted, but with a qualifier a scanner cannot check -> tie-breaker weight only.
_VDP_ACCEPTED = {
    "lfi", "rfi", "path_traversal", "directory_traversal",
    "file_upload", "upload", "arbitrary_file", "file_delete",
    "content_delete", "xxe", "broken_access_control", "idor",
}
_B_VDP_ACCEPTED = 0.75

# per-candidate weights (higher = pull the plugin up into a deeper tier)
_W_CONFIRMED = 8.0   # already dynamically confirmed — always outranks a candidate
_W_AXIS      = 3.0   # engine 7 — a purpose-built axis starred it, i.e. it already cleared that
                     # axis's own qualification test. Parity with authz: 2026-08-04 measured 44
                     # starred rows over 20 plugins, and BOTH confirmed findings of that round were
                     # among them, so a starred row is worth reading before a generic sink hit.
_W_AUTHZ     = 3.0   # authz_review / broken-access-control — taint-blind, real-bug heavy.
                     # This full weight is kept for Type B: unauth/rest-open reachable, OR an
                     # UNKNOWN boundary (we do not sink what precision could not classify).
_W_AUTHZ_AUTHREQ = 1.0  # Type A: authz_review whose entry precision resolved to `entry=authed`
                     # AND no named-impact class. The low-value, rarely-VDP-eligible BAC subset
                     # (2026-08-11 directive). Above _W_OTHER (0.5) so engine4 still surfaces it,
                     # but below every injection sink so it stops crowding out the VDP classes.
                     # A sensitive class on the same candidate still adds _B_VDP_HIGH (3.0) —
                     # so an authed BAC that reaches options_write/privesc is NOT deprioritised.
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

# === TIER 3 RETIRED - 2026-07-30, user directive, decided on measured yield ===
# Of the 110 dynamically confirmed findings in the KB at that date, the tier they came from was:
#     Tier 1  62  (~6 slots/round  -> ~10.3 per slot)
#     Tier 2  29  (~11 slots/round -> ~2.6 per slot)
#     Tier 3   0  (~15 slots/round -> 0)
# Tier 3 ("trust the automated pass") had never produced a confirmed finding, so half of every
# round was paying download+scan cost for no measured output. Note the honest caveat: 0 is
# "we never read them", not "they were clean". Either way the effort belongs in the read tiers.
# So the buckets are now 8 + 12 = 20 targets, and NOTHING is left recon-only. If a caller passes
# more slugs than the buckets hold, the leftovers are reported as NOT COVERED rather than quietly
# labelled a tier - a recon-only bucket that looks like coverage is exactly the failure mode the
# coverage discipline in DIAGNOSIS_PROTOCOL.md warns about.
DEFAULT_K1 = 8       # top-K1 (surface>0) -> Tier 1 (full read)
DEFAULT_K2 = 12      # next-K2 (surface>0) -> Tier 2 (flow-slice read)

TIER_LABEL = {
    1: "full read (flow + auth boundary + logic)",
    2: "flow-slice read (entrypoint->sanitize->sink->guard)",
    3: "NOT COVERED (tier 3 retired 2026-07-30 - raise --tier1/--tier2 or cut the count)",
}


def is_unauth(vf) -> bool:
    """True if precision.py resolved this candidate's entry point to an
    unauthenticated / open-REST boundary (tag written into `rationale`)."""
    r = getattr(vf, "rationale", "") or ""
    return "entry=unauth" in r or "entry=rest-open" in r


def is_authed(vf) -> bool:
    """True only when precision.py POSITIVELY resolved the entry point to an
    authenticated boundary (`entry=authed`). An UNKNOWN / untagged boundary is
    deliberately NOT authed here: we deprioritise Type-A BAC only when we are sure
    a login is required, never on a boundary the tagger could not classify
    (2026-08-11 directive — see module docstring)."""
    r = getattr(vf, "rationale", "") or ""
    return "entry=authed" in r


def surface(vfs: list) -> tuple[float, dict]:
    """Attack-surface score + signal breakdown from one plugin's verified findings.

    Each positive candidate is counted once, into the heaviest bucket it matches
    (confirmed > authz > dataflow-solo > high-risk sink > other)."""
    pos = [v for v in vfs if getattr(v, "verdict", "") in POSITIVE_VERDICTS]
    sig = {"authz": 0, "authz_authreq": 0, "dataflow": 0, "high_risk": 0,
           "confirmed": 0, "axis": 0,
           "xss": 0, "other": 0, "unauth": 0, "unauth_critical": 0,
           "vdp": 0, "vdp_high": 0, "vdp_accepted": 0, "total": len(pos)}
    for v in pos:
        cls = (getattr(v, "vuln_class", "") or "").lower()
        verdict = getattr(v, "verdict", "")
        if verdict == "confirmed":
            sig["confirmed"] += 1
        elif verdict == "authz_review":
            # 2026-08-11: split Type A (positively login-gated, low value) from Type B (unauth /
            # unknown boundary / sensitive-reaching). A named-impact class still adds vdp_high
            # below, so an authed BAC that reaches options_write/privesc is NOT deprioritised.
            if is_authed(v) and cls not in _VDP_HIGH_THREAT:
                sig["authz_authreq"] += 1
            else:
                sig["authz"] += 1
        elif verdict == "axis_review":
            sig["axis"] += 1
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
        # Wordfence High Threat (>= 25 installs) beats everything else for submittability,
        # so it is counted separately and weighted heaviest of the VDP signals.
        if cls in _VDP_HIGH_THREAT:
            sig["vdp_high"] += 1
        elif cls in _VDP_ACCEPTED:
            sig["vdp_accepted"] += 1
        if is_unauth(v):
            sig["unauth"] += 1
            if cls in _CRITICAL:
                sig["unauth_critical"] += 1
    score = (sig["confirmed"] * _W_CONFIRMED
             + sig["axis"] * _W_AXIS
             + sig["authz"] * _W_AUTHZ
             + sig["authz_authreq"] * _W_AUTHZ_AUTHREQ
             + sig["dataflow"] * _W_DATAFLOW
             + sig["high_risk"] * _W_HIGH
             + sig["xss"] * _W_XSS
             + sig["other"] * _W_OTHER
             + sig["unauth"] * _B_UNAUTH
             + sig["unauth_critical"] * _B_UNAUTH_CRITICAL
             + sig["vdp"] * _B_VDP
             + sig["vdp_high"] * _B_VDP_HIGH
             + sig["vdp_accepted"] * _B_VDP_ACCEPTED)
    return round(score, 2), sig


def assign_tiers(results: list[dict], k1: int = DEFAULT_K1,
                 k2: int = DEFAULT_K2) -> list[dict]:
    """Annotate each bulk result with surface score + review tier; return sorted
    by surface desc.

    Rank-based buckets with a floor: a plugin with zero surface is never promoted to fill a
    quota - a zero-surface target still gets its unauthenticated entry points swept by
    guard_sweep.py, which is what actually found the 2026-07-30 SSRF, so it is not "unread"
    in the way a low-surface plugin with candidates would be.
    Tier 3 is no longer a coverage tier: it means "outside the read buckets", i.e. NOT COVERED.
    Each result should carry 'vfs' (missing -> treated as zero surface)."""
    for r in results:
        r["surface_score"], r["surface"] = surface(r.get("vfs") or [])
    ranked = sorted(results, key=lambda r: (-r.get("surface_score", 0.0),
                                            r.get("slug", "")))
    n1 = n2 = 0
    for r in ranked:
        if r.get("surface_score", 0.0) <= 0:
            # No candidate to read - but NOT "unread": guard_sweep still enumerates its
            # unauthenticated entry points, which is how woocommerce-mercadopago (surface 0.0)
            # got its payment webhooks reviewed on 2026-07-30.
            r["tier"] = 3
            r["tier_reason"] = "no-candidates"
        elif n1 < k1:
            r["tier"] = 1
            n1 += 1
        elif n2 < k2:
            r["tier"] = 2
            n2 += 1
        else:
            # Real candidates that no read bucket has room for. This is the honest
            # NOT-COVERED case and it should be loud.
            r["tier"] = 3
            r["tier_reason"] = "over-budget"
    return ranked


def _sig_str(sig: dict) -> str:
    parts = [f"{k}={sig[k]}" for k in
             ("confirmed", "authz", "authz_authreq", "dataflow", "high_risk", "xss",
              "unauth", "unauth_critical", "vdp", "vdp_high", "vdp_accepted",
              "other") if sig.get(k)]
    return ", ".join(parts) or "none"


def review_plan_md(results: list[dict]) -> list[str]:
    """Markdown lines: an engine-1 manual-review plan grouped by tier."""
    by: dict[int, list[dict]] = {1: [], 2: [], 3: []}
    for r in results:
        by[r.get("tier", 3)].append(r)
    lines = ["## Review plan (engine-1 manual)", ""]
    for t in (1, 2, 3):
        group = sorted(by[t], key=lambda r: -r.get("surface_score", 0.0))
        if t == 3:
            # Two different things used to hide in old tier 3. Keep them apart.
            no_cand = [r for r in group if r.get("tier_reason") == "no-candidates"]
            over = [r for r in group if r.get("tier_reason") == "over-budget"]
            if no_cand:
                lines.append(f"**Entry-point sweep only — no candidates** ({len(no_cand)})")
                lines.append("- Automation found nothing to read, so there is no candidate list - "
                             "but still run `guard_sweep.py --sensitive` and read any "
                             "unauthenticated handler it names (surface 0.0 is not 'safe': "
                             "woocommerce-mercadopago scored 0.0 and its payment webhooks still "
                             "needed reading).")
                lines.append("- " + ", ".join(f"`{r['slug']}`" for r in no_cand))
                lines.append("")
            if over:
                lines.append(f"**⚠ NOT COVERED — {len(over)} target(s) beyond the read buckets**")
                lines.append("- These have real candidates that no read bucket had room for, so "
                             "they are UNREAD. Tier 3 (recon only) was retired 2026-07-30 after "
                             "producing 0 of the first 110 confirmed findings, so this is not a "
                             "coverage tier: raise `--tier1`/`--tier2` or scan fewer targets, and "
                             "do NOT report these as covered.")
                for r in over:
                    s = r.get("surface", {})
                    risky = [k for k in ("authz", "dataflow", "unauth", "unauth_critical")
                             if s.get(k)]
                    note = f"  (has {', '.join(risky)} hits — read these first)" if risky else ""
                    lines.append(f"- `{r['slug']}` v{r.get('version','')} — "
                                 f"surface {r.get('surface_score', 0.0)}{note}")
                lines.append("")
            continue
        lines.append(f"**Tier {t} — {TIER_LABEL[t]}** ({len(group)})")
        if not group:
            lines.append("- (none)")
        else:
            for r in group:
                lines.append(f"- `{r['slug']}` v{r.get('version','')} — "
                             f"surface {r.get('surface_score', 0)} "
                             f"({_sig_str(r.get('surface', {}))})")
        lines.append("")
    return lines
