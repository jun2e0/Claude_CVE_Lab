#!/usr/bin/env python
"""Record the Easy HTTPS Redirection subscriber-level BAC chain."""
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
    plugin="https-redirection",
    version="2.0.1",
    file="classes/ehssl-non-https-resources-scan-update.php",
    line=136,
    vuln_class="broken_access_control",
    sink="authed-ajax:ehssl_get_scanned_resources_table",
    code="wp_ajax_ehssl_get_scanned_resources_table -> handle_get_non_https_resources_table() -> render_http_scan_result_table()",
    engines=["engine1-manual", "engine4-authz"],
    agreement=True,
    guards=[],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="medium",
    source="(no request input needed)",
    rationale=(
        "Three wp_ajax_ handlers are registered with NO nonce and NO capability check: "
        "ehssl_get_scanned_resources_table and ehssl_load_static_resources_table_page (both -> "
        "render_http_scan_result_table()) and ehssl_save_dashboard_order. Any authenticated user, "
        "including a Subscriber, can call them. The two renderers matter beyond the data they show, "
        "because the markup they return contains "
        "wp_nonce_field-equivalent output: wp_create_nonce('ehssl_update_all_http_urls') minted for the "
        "CALLER. That nonce is the ONLY gate on wp_ajax_ehssl_update_http_urls -> "
        "handle_update_http_urls(), which has no capability check either and reaches "
        "update_urls() -> update_urls_in_post_type_item() -> $wpdb->update($wpdb->posts, "
        "['post_content','post_excerpt'], ['ID' => ...]). So a Subscriber can hand themselves the token "
        "for a privileged bulk content-rewrite action."
    ),
    diff=(
        "--- a/classes/ehssl-non-https-resources-scan-update.php\n"
        "+++ b/classes/ehssl-non-https-resources-scan-update.php\n"
        "@@\n"
        "     public function handle_get_non_https_resources_table() {\n"
        "+        if ( ! current_user_can( 'manage_options' ) ) {\n"
        "+            wp_send_json_error( array( 'message' => 'Forbidden' ), 403 );\n"
        "+        }\n"
        "@@\n"
        "     public function handle_update_http_urls() {\n"
        "+        if ( ! current_user_can( 'manage_options' ) ) {\n"
        "+            wp_send_json_error( array( 'message' => 'Forbidden' ), 403 );\n"
        "+        }\n"
        "         if ( ! check_ajax_referer( 'ehssl_update_all_http_urls', 'nonce', false ) ) {\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "three authed-ajax handlers with no nonce and no capability; one of them leaks the nonce for a privileged action",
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
    "method": "engine3-dynamic+chain+escalation",
    "evidence": (
        "Lab: WP 7.0.1, https-redirection 2.0.1. Actor: a SUBSCRIBER "
        "(manage_options=false, edit_posts=false), authenticated with real cookies. "
        "POST admin-ajax.php action=ehssl_get_scanned_resources_table -> HTTP 200 returning the admin "
        "scan-results table markup, including "
        "<input type=\"hidden\" name=\"ehssl_update_all_http_urls_nonce\" value=\"...\"> - a nonce for a "
        "privileged action, minted for the subscriber. Same for "
        "ehssl_load_static_resources_table_page. POST action=ehssl_save_dashboard_order -> "
        "{\"success\":true,\"data\":\"[\\\"rt_marker\\\"]\"}, i.e. the subscriber's write landed. "
        "Registration on the AJAX endpoint was verified with a request-tagged $wp_filter probe at "
        "shutdown: wp_ajax_ehssl_save_dashboard_order registered=YES on admin-ajax.php (these handlers "
        "are added from an admin_init callback, and admin_init DOES fire there)."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass, with two hypotheses REJECTED by measurement and kept. "
        "(a) Followed the leaked nonce to its use: wp_ajax_ehssl_update_http_urls -> "
        "handle_update_http_urls() is gated by check_ajax_referer('ehssl_update_all_http_urls') and "
        "NOTHING else, and reaches $wpdb->update($wpdb->posts, ['post_content','post_excerpt']). That is "
        "the escalation - subscriber-triggered bulk rewrite of post content. NOT REPRODUCED end to end: "
        "the lab's scan table stayed empty (the plugin's find_matches() did not record my planted "
        "http:// image URL), and with zero rows the handler answers 'completed, processed 0'. So the "
        "reach is established from code plus the measured nonce leak; the terminal write is not claimed "
        "as demonstrated. On a real site the table is populated the moment an admin runs the scan. "
        "(b) REJECTED: I expected ehssl_save_dashboard_order to WIPE the settings, because it does "
        "update_option('httpsrdrctn_options', $httpsrdrctn_options) on a global that "
        "register_httpsrdrctn_settings() only populates when $_GET['page'] === 'ehssl_settings'. "
        "Measured: the option kept https/https_domain/https_pages_array/force_resources and merely "
        "gained the new key. Hypothesis dead - do not repeat it. "
        "(c) Worth recording from the same experiment: the plugin rewrites http:// to https:// in OUTPUT, "
        "so reading a value back through echo/wp-cli showed 'https' while the DB held 'http'. Print with "
        "the scheme broken up when measuring this plugin, or the tool lies to you."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N = 5.4 (claimed: measured subscriber reach to admin scan data "
    "+ a privileged-action nonce, and a subscriber write that lands) | up to I:H if the "
    "ehssl_update_http_urls rewrite is demonstrated on a site with a populated scan table - not claimed here"
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
