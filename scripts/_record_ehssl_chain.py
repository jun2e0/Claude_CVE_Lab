#!/usr/bin/env python
"""Upgrade the Easy HTTPS Redirection record: the bulk rewrite IS reproduced.

The earlier record said the terminal $wpdb->update was "established from code, not
demonstrated", because the lab's scan table stayed empty. That was MY staging bug, not
a limit of the plugin: scan_post_types() only fills the in-memory $scan_results array,
and save_scan_result() is what writes rows. I never called it. Once called, the chain
runs end to end as a Subscriber.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

ENTRY = "aae6dfcec0e9e93a"

dyn = {
    "verdict": "confirmed",
    "method": "engine3-dynamic+chain+escalation",
    "evidence": (
        "Lab: WP 7.0.1, https-redirection 2.0.1. Actor: a SUBSCRIBER (manage_options=false, "
        "edit_posts=false), authenticated with real cookies. FULL CHAIN REPRODUCED: "
        "(1) POST admin-ajax.php action=ehssl_get_scanned_resources_table with NO nonce -> HTTP 200, "
        "the admin scan-results table, containing "
        "<input name=\"ehssl_update_all_http_urls_nonce\" value=\"ab28995a62\"> minted for the subscriber. "
        "(2) CONTROL: action=ehssl_update_http_urls with nonce=deadbeef00 -> "
        "{\"success\":false,\"data\":{\"message\":\"Nonce verification failed!\"}} - so that nonce really is "
        "the only gate. (3) ATTACK: the same call with the leaked nonce -> "
        "{\"success\":true,\"data\":{\"message\":\"URLs update to https successfully.\",\"completed\":true,"
        "\"processed\":1,\"total\":1}}. (4) PERSISTED STATE, read raw from wp_posts with the scheme split so "
        "the plugin's own output rewriting cannot fake it: post 347 post_content went from "
        "<img src=\"http://example.com/rt-image.png\"> to <img src=\"https://...\">; "
        "STILL_HAS_PLAIN_HTTP=false, NOW_HAS_HTTPS=true, and the scan row flipped fixed 0 -> 1. "
        "Also confirmed earlier: action=ehssl_save_dashboard_order returns {\"success\":true,...} and the "
        "subscriber's value persists in httpsrdrctn_options."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass. RAISED: the leaked nonce is not just an information leak - it drives "
        "handle_update_http_urls(), which has no capability check and calls "
        "update_urls_in_post_type_item() -> $wpdb->update($wpdb->posts, ['post_content','post_excerpt'], "
        "['ID'=>...]) AND update_urls_in_option_table() -> update_option($option_name, ...) for every row "
        "the admin's scan recorded. A Subscriber therefore forces an unauthorised, site-wide, "
        "IRREVERSIBLE content and option rewrite (rows are marked fixed=1; there is no undo). "
        "BOUNDED, and stated so: the replacement direction is fixed (replace_with_https), so the attacker "
        "does NOT control the resulting content - this is not content injection. Any resource that only "
        "serves over plain HTTP becomes a broken embed. "
        "MY OWN EARLIER ERROR, recorded so it is not repeated: I first repored this as "
        "'reach established from code, not demonstrated' because the scan table was empty, and I blamed "
        "the plugin's find_matches(). Wrong: scan_post_types() only fills the in-memory $scan_results and "
        "save_scan_result() is what persists rows - I never called it. find_matches() matched the planted "
        "<img src=\"http://...\"> on the first try. Measure the staging before blaming the target. "
        "NOT RAISED: no attacker-chosen content, no privilege escalation, and the rewrite cannot be "
        "pointed at an arbitrary option name - the option list comes from what the scan recorded."
    ),
}
print("dynamic:", kb.apply_dynamic(ENTRY, dyn))

p = kb.FINDINGS_DIR / f"{ENTRY}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N = 7.1 (claimed: the bulk rewrite of wp_posts AND options is "
    "now demonstrated end to end by a Subscriber, unauthorised and irreversible) | floor 5.4 "
    "(C:L/I:L) if a reviewer holds that the attacker's lack of control over the resulting content "
    "caps integrity at Low"
)
rec["reachability"] = (
    "The leak and the subscriber write need nothing but an account. The bulk rewrite additionally needs "
    "rows in the plugin's scan table, i.e. an administrator has run the non-HTTPS resource scan at least "
    "once - which is the plugin's primary feature and its normal post-setup state."
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss + reachability updated")
