#!/usr/bin/env python
"""Record the wpDataTables Lite subscriber-level missing-authorization option writes."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402
from rt.verifier import VerifiedFinding  # noqa: E402

vf = VerifiedFinding(
    plugin="wpdatatables",
    version="6.5.1.3",
    file="controllers/wdt_functions.php",
    line=400,
    vuln_class="broken_access_control",
    sink="authed-ajax:wdtHideRating (+5 sibling handlers)",
    code=(
        "add_action('wp_ajax_wdtHideRating','wdtHideRating') -> update_option('wdtRatingDiv','yes'); "
        "same shape for wdt_remove_forminator_notice, wdt_remove_promo_notice, wdt_remove_bundles_notice, "
        "wdtHideSimpleTableAlert, wdtTempHideRating"
    ),
    engines=["engine1-manual", "engine4-authz", "engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="low",
    source="(no request input needed - action name only)",
    rationale=(
        "Six wp_ajax_ handlers in controllers/wdt_functions.php are registered with NO nonce check and "
        "NO capability check, and every one of them calls update_option(): wdtHideRating -> "
        "update_option('wdtRatingDiv','yes'); wdt_remove_forminator_notice -> "
        "update_option('wdtShowForminatorNotice','no'); wdt_remove_promo_notice -> "
        "update_option('wdtShowPromoDiscountNotice','no'); wdt_remove_bundles_notice -> "
        "update_option('wdtShowBundlesNotice','no'); wdtHideSimpleTableAlert -> "
        "update_option('wdtSimpleTableAlert', false); wdtTempHideRating -> "
        "update_option('wdtTempFutureDate', <today+7d>). Any authenticated user down to Subscriber can "
        "invoke them, and because there is no nonce they are also CSRF-able against an administrator. "
        "The vendor's own newer handlers in the same file (wdt_remove_ivyforms_promo_notice, "
        "wdt_dismiss_ivyforms_promo_user) DO call check_ajax_referer - the six above were left behind."
    ),
    diff=(
        "--- a/controllers/wdt_functions.php\n"
        "+++ b/controllers/wdt_functions.php\n"
        "@@\n"
        " function wdtHideRating()\n"
        " {\n"
        "+    check_ajax_referer('wdt_notice_nonce', 'nonce');\n"
        "+    if (!current_user_can('manage_options')) {\n"
        "+        wp_send_json_error(array('message' => 'Forbidden'), 403);\n"
        "+    }\n"
        "     update_option('wdtRatingDiv', 'yes');\n"
        "@@ (same guard for wdtRemoveForminatorNotice, wdtRemovePromoNotice,\n"
        "    wdtRemoveBundlesNotice, wdtHideSimpleTableAlert, wpdtTempHideRatingDiv)\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "six authed-ajax handlers, no nonce, no capability, each writing a site option",
    }],
)

status = kb.record(vf, context={
    "wordpress": "7.0.1", "php": "8.3.32",
    "docker_image": "wordpress:latest", "os": "Windows 11",
})
entry_id = vf.fingerprint()
print("recorded:", status, entry_id)

dyn = {
    "verdict": "confirmed",
    "method": "engine3-dynamic+escalation",
    "evidence": (
        "Lab: WP 7.0.1 / PHP 8.3.32, wpdatatables 6.5.1.3 (free). Actor: user 'subscriber_test' "
        "(role subscriber), authenticated with real cookies, NO nonce sent. "
        "POST /wp-admin/admin-ajax.php action=wdtHideRating -> [\"success\"]; option wdtRatingDiv, "
        "deleted immediately before the request, read back as 'yes' via wp-cli. Same result for "
        "wdt_remove_forminator_notice (wdtShowForminatorNotice='no'), wdt_remove_promo_notice "
        "(wdtShowPromoDiscountNotice='no'), wdt_remove_bundles_notice (wdtShowBundlesNotice='no'), "
        "wdtHideSimpleTableAlert (wdtSimpleTableAlert=''), wdtTempHideRating "
        "(wdtTempFutureDate='2026-08-05'). Controls: the same request with NO cookie returns '0' "
        "(these are wp_ajax_ only, so unauthenticated callers are rejected by core - the boundary "
        "crossed here is subscriber -> administrator settings, not anonymous); the vendor's two newer "
        "handlers wdt_remove_ivyforms_promo_notice and wdt_dismiss_ivyforms_promo_user answered "
        "{\"success\":false,\"data\":{\"message\":\"Security check failed.\"}} to the same subscriber, "
        "which shows the probe itself is not privileged and the six hits are a real gap, not a "
        "mis-signed request."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass run; it did NOT raise the score, and here is what was tried. "
        "(1) Re-read all six handlers to the end: none of them reads ANY request parameter - the value "
        "written is a hard-coded literal ('yes'/'no'/false) or a server-computed date. So there is no "
        "injection into the option value and no stored-XSS primitive. "
        "(2) Traced every written option to its read sites (grep over the plugin): wdtRatingDiv, "
        "wdtShowForminatorNotice, wdtShowPromoDiscountNotice, wdtShowBundlesNotice and wdtTempFutureDate "
        "are read ONLY inside wdt_functions.php notice-display conditionals, and wdtSimpleTableAlert only "
        "in templates/admin/table-settings/simple_table_preview_block.inc.php to decide whether an alert "
        "box prints. Every read site is a boolean gate on admin_notices output; none of them feeds a "
        "query, a file path, a capability decision or an echo of the stored value. "
        "(3) Looked for a second stage in the same file: the neighbouring option writers that DO carry "
        "impact (table config, plugin settings) are in wdt_admin_ajax_actions.php and are all gated by "
        "wdtSaveTableWithColumns-style capability+nonce checks (31 of 38 entry points guarded per "
        "guard_sweep), so there is no unguarded neighbour to chain into. "
        "(4) Conclusion: the ceiling is 'a subscriber (or a CSRF'd admin) permanently suppresses "
        "wpDataTables' admin notices'. Integrity impact stays Low; no confidentiality or availability "
        "impact. Reported at the floor value, not inflated."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N = 4.3 (claimed: measured subscriber-level write of six "
    "administrator-scoped options with no nonce and no capability check) | no higher branch found - "
    "every option is read only as a notice-display boolean (see escalation notes)"
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
