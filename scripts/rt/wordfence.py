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

HIGH_THREAT_FLOOR = 25       # 25-999 must be wordpress.org-listed — auto-satisfied (we download from wp.org)
COMMON_DANGEROUS_FLOOR = 500  # 500-999 must be wp.org-listed; premium excluded < 1,000 — also auto-satisfied

# --------------------------------------------------------------------------- class buckets
# Keys align with venue.py's canonical types where one exists, so the crosshair and the submit gate
# speak the same language. Labels are Wordfence's own wording.

# High Threat Vulnerabilities — in scope at >= 25 installs for unauth / low-level attackers.
HIGH_THREAT = {
    "arbitrary-php-upload": "Arbitrary PHP File Upload",
    "arbitrary-php-read": "Arbitrary PHP File Read",
    "arbitrary-php-delete": "Arbitrary PHP File Deletion",
    "arbitrary-options-update": "Arbitrary Options Update",
    "rce": "Remote Code Execution",
    "authbypass-admin": "Authentication Bypass to Admin",
    "privesc-admin": "Privilege Escalation to Admin",
}

# Common and Dangerous Vulnerabilities — in scope at >= 500 installs.
COMMON_DANGEROUS = {
    "stored-xss": "Stored Cross-Site Scripting",
    "sqli": "SQL Injection",
}

# All Other in-scope types — need the TIER floor (standard 50k / resourceful 10k / 1337 500).
# This is Wordfence's "Explicitly In-Scope" list minus the two tiers above.
ALL_REMAINING = {
    "reflected-xss": "Reflected XSS (JS executes, no nonce)",
    "content-deletion": "Arbitrary Content Deletion",
    "file-upload": "Arbitrary (non-PHP) File Upload",
    "file-download": "Arbitrary File Download / Read",
    "file-delete": "Arbitrary File Deletion",
    "lfi": "LFI / RFI / Directory Traversal",
    "privesc-nonadmin": "Privilege Escalation to Non-Admin",
    "authbypass-nonadmin": "Authentication Bypass to Non-Admin",
    "info-disclosure": "Sensitive Information Disclosure",
    "poi": "PHP Object Injection (WITH a usable gadget in the software)",
    "backdoor": "Intentional backdoor accessible by threat actors",
}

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
# target, so it needs no slug here.
OOS_VENDOR_PROFILES = {
    "automattic": "Automattic",
    "yoast": "Yoast",
    "google": "Google",
    "facebook": "Facebook",
    "siteground": "SiteGround",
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
        "high_threat": {"floor": HIGH_THREAT_FLOOR, "classes": HIGH_THREAT,
                        "subband": _subband(mn, mx, HIGH_THREAT_FLOOR)},
        "common_dangerous": {"floor": COMMON_DANGEROUS_FLOOR, "classes": COMMON_DANGEROUS,
                             "subband": _subband(mn, mx, COMMON_DANGEROUS_FLOOR)},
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

    ht = c["high_threat"]
    L.append(f"#   [High Threat  >= {ht['floor']}]  {_fmt_band(ht['subband'], mn, mx)}")
    L.append("#       " + " · ".join(ht["classes"].values()))

    cd = c["common_dangerous"]
    L.append(f"#   [Common&Dangerous  >= {cd['floor']}]  {_fmt_band(cd['subband'], mn, mx)}")
    L.append("#       " + " · ".join(cd["classes"].values()))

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
