"""Confirm the SINK-line record of the same wp-google-map-plugin 4.9.7 defect.

The KB holds two candidate records for one defect: c29ad63eddcc564d at the registration
(core/class.initiate-core.php:26, from engine4/authz) and 67e5e41615e7488d at the sink
(:205, from the taint engine). One defect, one patch, one submission — but both records
carry the evidence so neither reads as unreviewed in a later round.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

SAME = (
    "SAME DEFECT as c29ad63eddcc564d, recorded at the sink line rather than the registration "
    "line. core/class.initiate-core.php:205 is the "
    "update_option( $_POST['productslug'] . '_latest_version', serialize($response) ) that the "
    "unguarded handler at :180 — registered at :26 — reaches. Confirmed dynamically against the "
    "CURRENT release 4.9.7 (WP 7.0.1 / PHP 8.3.32, vendor hosts pinned to 127.0.0.1): Subscriber "
    "'rtsub_wpgmp' POSTing action=check_products_updates with no nonce returned HTTP 200 and "
    "created wp_options rows rtpwned_latest_version and siteurl_latest_version (both deleted "
    "beforehand), while logged-out returned HTTP 400 and 'siteurl' itself stayed untouched.\n"
    "4.9.7 is the vendor's SECURITY release — it added check_ajax_referer + "
    "current_user_can('manage_options') to the sibling wpgmp_ajax_call and a nonce + edit_posts "
    "check to fc_load_template, and left this handler alone. Affected range is <= 4.9.7, not "
    "<= 4.9.6.\n"
    "Chaining: negative and measured. '_latest_version' grep across the 4.9.7 tree returns only "
    "this write — the plugin never reads the option back, so there is no second-order chain; the "
    "fixed suffix keeps core switches out of reach (productslug=siteurl created "
    "siteurl_latest_version and left siteurl alone); the option value comes from the vendor "
    "response, not the attacker; and the outbound URL is a hardcoded literal, so there is no SSRF."
)

DYN = {
    "verdict": "confirmed",
    "engine": "engine3-dynamic",
    "evidence": SAME,
    "impact": (
        "Authenticated (Subscriber) missing authorization: arbitrary-prefix WordPress option "
        "creation with a non-attacker-controlled value, a forced outbound vendor request, and a "
        "forced PHP fatal when the vendor host is unreachable. No privilege escalation."
    ),
    "root_cause": (
        "core/class.initiate-core.php:26 registers wp_ajax_check_products_updates "
        "unconditionally; the handler at :180 has no nonce and no capability check before the "
        "update_option() at :205."
    ),
    "escalation_attempted": (
        "Covered on the paired record c29ad63eddcc564d — escalation pass run, result NEGATIVE, "
        "bounds measured rather than asserted (no read site for the written option, fixed "
        "'_latest_version' suffix blocks core options, value not attacker-controlled, outbound "
        "URL hardcoded)."
    ),
    "cve_due_diligence": (
        "Covered on the paired record c29ad63eddcc564d — verdict probably_new (search depth). No "
        "advisory names an unauthorised option write via wp_ajax_check_products_updates; "
        "CVE-2026-8732 is the Pro temp-access handler, CVE-2026-9594 / CVE-2026-2580 / "
        "CVE-2026-3222 are other code fixed by 4.9.6."
    ),
    "cvss": (
        "Claimed floor 4.3 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N; 5.4 (A:L) defensible "
        "once the forced-fatal branch counts."
    ),
    "preconditions": "Plugin active and the attacker holds any account (Subscriber suffices).",
    "method": "engine3-dynamic + escalation/chain pass + CVE due diligence (paired record)",
}

print("67e5e41615e7488d ->", kb.apply_dynamic("67e5e41615e7488d", DYN))
