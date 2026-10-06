"""Wordfence Bug Bounty scope — the single source of truth for `wordfence모드`.

WHY THIS MODULE EXISTS
----------------------
Wordfence's scope is NOT the same as WPScan's or Patchstack's, and its install-count floor is not
one number — it depends on the vulnerability TYPE and on the researcher's TIER. Getting this wrong
is exactly the venue error venue.py was written to stop (wp-remote-users-sync: right type, wrong
tier). So `wordfence모드` narrows target selection and the hunting crosshair to what Wordfence will
actually pay for, and this module encodes the three facts that decide it:

  1. Install floor by type + tier (the gate that gets skipped).
  2. Which vulnerability classes are in scope at a given install band (the hunting crosshair).
  3. Which vendors are out of scope entirely (Automattic, Yoast, Google, Facebook, SiteGround).

venue.py already applies (1) as the submit-header gate; it imports WF_TIERS and is_oos_vendor from
here so the two never drift. pick_targets.py --wordfence uses (2) to print the crosshair and (3) to
drop out-of-scope vendors from the pool.

⚠ The user is a STANDARD researcher (2026-09-12), so `all-other` types need >= 50,000 installs.
   That is the default tier. --wf-tier resourceful|1337 lowers the floor if the tier changes;
   re-read the tier note before using it.
"""
from __future__ import annotations

import re

# --------------------------------------------------------------------------- tiers
# "All Other Vulnerabilities" install floor, by researcher tier (from the Wordfence scope page).
# High Threat (>=25) and Common & Dangerous (>=500) do NOT depend on tier — only this bucket does.
WF_TIERS = {
    "standard": 50_000,      # the user's current tier (2026-09-12)
    "resourceful": 10_000,
    "1337": 500,
}
DEFAULT_TIER = "standard"

# --------------------------------------------------------------------------- severity floors
# ⛔ Wordfence severity — and therefore the install floor — is a function of (vuln CLASS × attacker
# PRIVILEGE), NOT of the class alone. The user relayed Wordfence's own Critical/High example lists
# (2026-09-16): the SAME class is Critical (>=25) when reachable UNAUTHENTICATED and High (>=500)
# when it needs a Subscriber/Customer login. Modelling SQLi/Stored XSS (and file read/delete,
# privesc, missing-auth-to-critical-data) as a flat >=500 "Common & Dangerous" bucket was the bug
# that made the 2026-09-16 round drop UNAUTHENTICATED SQLi/Stored XSS out of scope for the 100-499
# install sub-band. severity_floor() below is the single source of truth; venue.wf_threshold and the
# crosshair both go through it.
CRITICAL_FLOOR = 25          # Critical-severity vulns (the unauthenticated high-impact list). 25-999
                             # must be wordpress.org-listed — auto-satisfied (we download from wp.org).
HIGH_FLOOR = 500             # High-severity vulns (the Subscriber/Customer high-impact list). 500-999
                             # must be wp.org-listed; premium excluded < 1,000 — also auto-satisfied.
# Back-compat aliases (venue.py imports these names).
HIGH_THREAT_FLOOR = CRITICAL_FLOOR
COMMON_DANGEROUS_FLOOR = HIGH_FLOOR

# The high-impact vulnerability FAMILY. Each of these is Critical (floor 25) when reachable
# UNAUTHENTICATED and High (floor 500) when reachable by Subscriber/Customer. Keys align with
# venue.py's canonical types so the crosshair and the submit gate speak the same language.
IMPACT_CLASSES = {
    "rce": "Remote Code Execution",
    "arbitrary-php-upload": "Arbitrary File Upload to RCE",
    "file-upload-rce": "Arbitrary File Upload to RCE",
    "arbitrary-php-read": "Arbitrary File Read",
    "arbitrary-file-read": "Arbitrary File Read",
    "file-download": "Arbitrary File Read",
    "arbitrary-php-delete": "Arbitrary File Deletion",
    "arbitrary-file-delete": "Arbitrary File Deletion",
    "file-delete": "Arbitrary File Deletion",
    "arbitrary-options-update": "Arbitrary Options Update",
    "sqli": "SQL Injection",
    "stored-xss": "Stored Cross-Site Scripting",
    "privesc": "Privilege Escalation",
    "privesc-admin": "Privilege Escalation to Admin",
    "missing-auth-critical": "Missing Authorization to Critical Data Alteration/Read",
    "bac-critical": "Missing Authorization to Critical Data Alteration/Read",
}
# Authentication Bypass to Admin is Critical by definition (unauth -> admin). Floor 25, no priv split.
CRITICAL_UNCONDITIONAL = {"authbypass-admin": "Authentication Bypass to Admin"}

# Ordered display labels that mirror Wordfence's own Critical / High example lists (the two lists the
# user relayed). severity_floor() is the machine logic; these are the human-readable crosshair rows.
# Keep them in sync with IMPACT_CLASSES + CRITICAL_UNCONDITIONAL (test_wordfence locks the floors).
_CRITICAL_DISPLAY = [
    "Remote Code Execution", "Arbitrary File Upload to RCE", "Arbitrary File Read",
    "Arbitrary File Deletion", "Arbitrary Options Update", "Privilege Escalation",
    "SQL Injection", "Stored Cross-Site Scripting",
    "Missing Authorization to Critical Data Alteration/Read", "Authentication Bypass to Admin",
]
_HIGH_DISPLAY = [
    "Remote Code Execution", "Arbitrary File Upload to RCE", "Arbitrary File Deletion",
    "Arbitrary File Read", "Privilege Escalation to Admin", "SQL Injection",
    "Stored Cross-Site Scripting", "Missing Authorization to Critical Data Alteration/Read",
]

# Lower-severity but still in-scope types — need the researcher TIER floor (standard 50k / resourceful
# 10k / 1337 500). Wordfence's "Explicitly In-Scope" list minus the Critical/High family above.
ALL_REMAINING = {
    "reflected-xss": "Reflected XSS (JS executes, no nonce)",
    "content-deletion": "Arbitrary Content Deletion",
    "file-upload": "Arbitrary (non-PHP) / limited File Upload",
    "lfi": "LFI / RFI / Directory Traversal (not reaching RCE or arbitrary file read)",
    "privesc-nonadmin": "Privilege Escalation to Non-Admin (authenticated)",
    "authbypass-nonadmin": "Authentication Bypass to Non-Admin",
    "info-disclosure": "Sensitive Information Disclosure",
    "poi": "PHP Object Injection (WITH a usable gadget in the software)",
    "backdoor": "Intentional backdoor accessible by threat actors",
}


def severity_floor(vtype: str, privilege: str = "unauthenticated",
                   tier: str = "standard") -> tuple[int, str]:
    """Install floor Wordfence applies to (class, privilege), and a label. Single source of truth.

    Critical (unauth high-impact class, or Auth-Bypass-to-Admin) -> 25.
    High (Subscriber/Customer high-impact class)                 -> 500.
    Everything else in-scope                                     -> tier floor (standard 50k).
    """
    priv = (privilege or "").lower()
    if vtype in CRITICAL_UNCONDITIONAL:
        return CRITICAL_FLOOR, "Critical (Auth Bypass to Admin)"
    if vtype in IMPACT_CLASSES:
        if priv == "unauthenticated":
            return CRITICAL_FLOOR, "Critical (unauthenticated high-impact)"
        if priv in ("subscriber", "customer"):
            return HIGH_FLOOR, "High (Subscriber/Customer high-impact)"
        # Contributor/Author (mid) and admin/editor/shop_manager (PR:H) are rejected by the
        # privilege gate in venue.decide, not by the floor; treat as High so the gate excludes them.
        return HIGH_FLOOR, "High (authenticated high-impact)"
    return tier_floor(tier), f"All Remaining In-Scope ({tier})"

# Explicitly OUT of scope for Wordfence at ANY install count / tier. Keys align with venue.WF_OUT
# plus the "Explicitly Out of Scope Vulnerabilities" list the user relayed 2026-09-12. Hunting these
# for a Wordfence submission is wasted effort — this is the big departure from the default §H
# crosshair, which actively rewards SSRF / business-logic (those go to WPScan / Patchstack instead).
ALWAYS_OUT = {
    "ssrf": "SSRF — all forms (and not a finding at all when wp_safe_remote_*/wp_http_validate_url is used)",
    "csrf": "Cross-Site Request Forgery",
    "missing-auth": "Missing Authorization (without a consequential CIA impact)",
    "idor": "Insecure Direct Object Reference",
    "open-redirect": "Open Redirect",
    "dos": "All DoS vulnerabilities",
    "business-logic": "Business-logic flaws — payment bypass / pricing / discount / order-workflow abuse",
    "poi-no-gadget": "PHP Object Injection WITHOUT a usable gadget",
    "api-key": "API key read / update / overwrite",
    "basic-info": "Basic Information Exposure / username enumeration / full path disclosure",
    "limited-upload": "Limited File Upload / safe-filetype upload / double-extension / macro-in-safe-file",
    "clickjacking": "Clickjacking / CSS injection / HTML injection / self-XSS",
}

# Privilege ceiling: only unauthenticated or the two common self-service roles are in scope.
WF_OK_ROLES = ("unauthenticated", "subscriber", "customer")
WF_PRH_ROLES = ("administrator", "editor", "shop_manager")   # PR:H (also any role with unfiltered_html)
WF_MID_ROLES = ("contributor", "author")                     # mid-level auth — out of scope

# --------------------------------------------------------------------------- out-of-scope vendors
# The scope page lists these by their wordpress.org author profile. We match the profile SLUG (the
# segment after profiles.wordpress.org/) rather than a display name, so an unrelated author called
# e.g. "Google Maps helper" is not swept up. WordPress Core itself is never a plugin/theme download
# target, so it needs no slug here — but WordPress.org first-party plugins (authored by the
# `wordpressdotorg` profile: Secure Custom Fields, Health Check, Performance Lab, …) ARE download
# targets and are maintained by the core/Automattic team, so Wordfence's "WordPress core" exclusion
# applies to them. Added 2026-10-07 after the 10k-100k band surfaced secure-custom-fields (author
# WordPress.org) — a full fan-out there would burn budget on an unpayable target.
OOS_VENDOR_PROFILES = {
    "automattic": "Automattic",
    "yoast": "Yoast",
    "google": "Google",
    "facebook": "Facebook",
    "siteground": "SiteGround",
    "wordpressdotorg": "WordPress.org (core/first-party)",
}
_PROFILE_RE = re.compile(r"profiles\.wordpress\.org/([A-Za-z0-9._-]+)")


def profile_slug(author_profile: str = "", author: str = "") -> str:
    """The wordpress.org profile slug from an author_profile URL or an author-HTML anchor, or ''.

    The plugins API returns `author` as an HTML anchor that CONTAINS the profile URL, and
    `author_profile` as the bare URL — either carries the slug, so both are searched.
    """
    m = _PROFILE_RE.search(f"{author_profile or ''} {author or ''}")
    return m.group(1).lower() if m else ""


def is_oos_vendor(author_profile: str = "", author: str = "") -> str | None:
    """Vendor display name if this author is an out-of-scope Wordfence vendor, else None."""
    return OOS_VENDOR_PROFILES.get(profile_slug(author_profile, author))


# --------------------------------------------------------------------------- the crosshair
def tier_floor(tier: str = DEFAULT_TIER) -> int:
    return WF_TIERS.get(tier, WF_TIERS[DEFAULT_TIER])


def _subband(mn: int, mx: int, floor: int) -> tuple[int, int] | None:
    """The slice of the user's [mn, mx] band whose members clear `floor`, or None if none do."""
    lo = max(mn, floor)
    return (lo, mx) if mx >= floor else None


def scope_crosshair(mn: int, mx: int, tier: str = DEFAULT_TIER) -> dict:
    """Which vulnerability classes are in scope for a plugin whose installs fall in [mn, mx].

    Returns a dict the caller renders. Each of the three in-scope buckets carries the sub-band of
    the user's band for which it is actually reachable — because a band like 25-10,000 clears the
    High Threat floor (25) for its whole width but the Common & Dangerous floor (500) only for its
    500-10,000 slice, and (at standard tier) the all-other floor (50,000) for NONE of it.
    """
    floor = tier_floor(tier)
    return {
        "tier": tier,
        "tier_floor": floor,
        "band": (mn, mx),
        # Critical = the UNAUTHENTICATED high-impact list (floor 25).
        "critical": {"floor": CRITICAL_FLOOR, "classes": _CRITICAL_DISPLAY,
                     "subband": _subband(mn, mx, CRITICAL_FLOOR)},
        # High = the Subscriber/Customer high-impact list (floor 500).
        "high": {"floor": HIGH_FLOOR, "classes": _HIGH_DISPLAY,
                 "subband": _subband(mn, mx, HIGH_FLOOR)},
        # Everything else in-scope needs the researcher TIER floor.
        "all_remaining": {"floor": floor, "classes": ALL_REMAINING,
                          "subband": _subband(mn, mx, floor)},
        "always_out": ALWAYS_OUT,
    }


def _fmt_band(sb: tuple[int, int] | None, mn: int, mx: int) -> str:
    if sb is None:
        return "✘ OUT for this entire band"
    lo, hi = sb
    if lo <= mn:
        return "✔ in scope for the whole band"
    return f"✔ in scope only for the {lo:,}–{hi:,} sub-band (members < {lo:,} do not qualify)"


def render_crosshair(mn: int, mx: int, tier: str = DEFAULT_TIER) -> str:
    """Human-readable crosshair for stderr + the round report (coverage discipline #5)."""
    c = scope_crosshair(mn, mx, tier)
    floor = c["tier_floor"]
    L = [f"# Wordfence scope crosshair — {tier} tier (all-other floor {floor:,}), "
         f"band {mn:,}–{mx:,}:"]
    L.append("#   ⛔ severity = class × PRIVILEGE: the SAME class is Critical (>=25) when "
             "UNAUTHENTICATED and High (>=500) when Subscriber/Customer.")

    cr = c["critical"]
    L.append(f"#   [Critical  >= {cr['floor']}  |  UNAUTHENTICATED]  {_fmt_band(cr['subband'], mn, mx)}")
    L.append("#       Unauthenticated: " + " · ".join(cr["classes"]))

    hi = c["high"]
    L.append(f"#   [High  >= {hi['floor']}  |  Subscriber/Customer]  {_fmt_band(hi['subband'], mn, mx)}")
    L.append("#       Subscriber/Customer: " + " · ".join(hi["classes"]))

    ar = c["all_remaining"]
    L.append(f"#   [All other in-scope  >= {ar['floor']:,} ({tier})]  {_fmt_band(ar['subband'], mn, mx)}")
    L.append("#       " + " · ".join(ar["classes"].values()))
    if ar["subband"] is None:
        L.append(f"#       -> below the {floor:,} floor these are WPScan-only here; do NOT hunt them "
                 f"in Wordfence mode. Raise the band to >= {floor:,} (or your tier) for them.")

    L.append("#   [ALWAYS OUT — any installs, WPScan-only]  do NOT hunt these in Wordfence mode:")
    L.append("#       " + " · ".join(ALWAYS_OUT.values()))
    L.append("#   [FOCUS — user directive 2026-09-12]  Wordfence mode hunts ONLY the ✔ buckets above. "
             "Do NOT spend any reading budget on ✘ (WPScan-only) classes — pour it into the ✔ classes "
             "(the VDP-scope high-value types) and go deeper there instead.")
    L.append("#   [Privilege]  only unauthenticated / Subscriber / Customer. "
             "Contributor & Author = mid-level = OUT. Administrator / Editor / Shop Manager = PR:H = OUT.")
    L.append("#   [Vendors OUT]  Automattic · Yoast · Google · Facebook · SiteGround · WordPress core "
             "(dropped from selection).")
    L.append("#   [Freshness]  no age filter — Wordfence assigns CVEs regardless of plugin age "
             "(unlike Patchstack VDP).")
    return "\n".join(L)
