"""Close Wordfence round 20261016_183008 (band 10k-1M, seed 2263512, wordfence
mode, standard tier, FULL 10-agent fan-out). 10 targets, 0 CONFIRMED.

All 10 targets clean for in-scope Wordfence classes. 45 scanner candidates
(engines 0/1b/2/4/7/8) closed below with per-row reasons from the fan-out
source review. No CONFIRMED ⇒ no engine3/chaining/CVE-DD/PoC/submission.

Note: performance-lab is the WordPress core Performance Team plugin (wp.org
profile "performanceteam") — OUT of Wordfence scope on venue grounds as well
as being technically clean (all entry points manage_options/activate_plugins).
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

R = {
 ("all-404-redirect-to-homepage","broken_access_control"):
   "P404REDIRECT_HideAlert/HideMsg authed-ajax nag-dismisser: update_option('P404_alert_msg','hidemsg') "
   "with a FIXED key and FIXED value — attacker controls neither ⇒ missing-authorization with no CIA "
   "impact, out of Wordfence scope (not Arbitrary Options Update).",

 ("cookiez","broken_access_control"):
   "cookiez_pointer_dismissed / admin_notice_dismiss are nonce-gated and write the caller's OWN "
   "user_meta or a fixed 'cookiez_dismissed_notices' array of registered notice IDs — self-scoped, no "
   "arbitrary key/value, no CIA ⇒ OOS.",
 ("cookiez","options_write"):
   "Settings::set -> update_option uses a FIXED option-name constant (COOKIEZ_CONTENT/COOKIEZ_SETTINGS) "
   "reached only via the admin update-settings REST route (manage_options). Not Arbitrary Options Update; admin-gated.",
 ("cookiez","php_object_injection"):
   "webhook-token.php:25 / notice-base.php:124 auto-unserialize get_option/get_user_meta, but the only "
   "writer stores a random token / an array of fixed notice IDs — no attacker-controlled serialized blob "
   "and no gadget. FP (POI-no-gadget OOS regardless).",

 ("instagram-feed","auth_bypass"):
   "SBI_Support_Tool magic-login init_temp_login -> wp_set_auth_cookie uses a token = encrypted "
   "wp_generate_password(35) minted ONLY by the admin-gated create handler (15-day expiry, "
   "non-enumerable). Strong-token-gated support feature, not an auth bypass.",
 ("instagram-feed","broken_access_control"):
   "The nopriv feed-AJAX handlers (sbi_load_more_clicked/sbi_resized_images_submit/sbi_do_locator) are "
   "sbi_verify_locator_token HMAC-gated (embedded in public HTML, page-viewer by design) and their "
   "$_POST['atts'] go through sanitize_raw_atts whose page_load_only path has NO switch case so all "
   "free-text atts are dropped; unauth-reachable SQL is $wpdb->prepare'd + rate-limited; "
   "sbi_dismiss_critical_notice is nonce-only on a fixed boolean (no CIA). No in-scope sink; builder "
   "handlers are manage_options.",
 ("instagram-feed","header_injection"):
   "SBI_Global_Settings import path is admin-only (manage_options) — above the subscriber/customer ceiling.",
 ("instagram-feed","lfi"):
   "SBI_Global_Settings.php:606 import is reached only by the admin settings-import handler "
   "(manage_options). Above ceiling.",
 ("instagram-feed","plugin_install"):
   "Vendor framework install_plugin requires install_plugins/activate_plugins (admin). Above ceiling.",
 ("instagram-feed","xss"):
   "SBI_Feed_Saver_Manager.php:362 and SBI_Source.php:409 are the admin builder_update handler "
   "(manage_options); the public feed render escapes every field (caption esc_attr/esc_html, urls "
   "esc_url). No low-priv rendered sink.",

 ("one-user-avatar","file_delete"):
   "unlink at class-wp-user-avatar.php:566 operates on wp_handle_upload's server-chosen destination "
   "(not an attacker path), fires only on a REJECTED upload, and sits inside the "
   "current_user_can('upload_files') branch (subscribers/customers lack it). Not arbitrary deletion; above ceiling.",

 ("perfect-woocommerce-brands","lfi"):
   "class-brands-exporter.php:75 is reached via wp_ajax_pwb_brands_import (nonce + manage_options) and "
   "reads the uploaded $_FILES tmp_name, not an arbitrary path. Admin-only, OOS.",
 ("perfect-woocommerce-brands","xss"):
   "class-system-status.php:17 print_r is wp_ajax_pwb_system_status (manage_options); the other hit is an "
   "admin page. Above the subscriber/customer ceiling.",

 ("siteleads","broken_access_control"):
   "Unauth siteleads_track_event validates every field against fixed lists / existing IDs "
   "(event_type/channel enums, widget_id/agent_id must exist, visitor_id=wp_is_uuid, page_url same-origin) "
   "and inserts via parameterized $wpdb->insert — junk analytics rows only, no CIA/SQLi/stored-XSS ⇒ "
   "business-logic/no-CIA, OOS.",
 ("siteleads","php_object_injection"):
   "Rest.php:50/51, FCPreviewWidget.php:35, FCWidgets.php:407: the data store is JSON-only "
   "(json_decode/json_encode); there is NO unserialize/maybe_unserialize anywhere in lib/. Writes require "
   "manage_options / events_nonce / a server-generated uuid. No attacker serialization ⇒ FP.",

 ("wp-security-audit-log","php_object_injection"):
   "AbstractView.php:124 / upgrade-notice.php:101 call update_user_meta with the literal constant '1' — "
   "no attacker data reaches the store; nonce+cap guarded. Axis engine mis-flagged a constant write. FP.",
 ("wp-security-audit-log","xss"):
   "list-events.php:241/245/249/253 are esc_attr(sanitize_text_field(wp_unslash($_GET[...]))) on an "
   "admin-only page; the logged-event render path esc_html/esc_url-escapes every %token% (plus a "
   "strip_tags backstop) and the viewer is current_user_can('view') = administrator only. No low-priv "
   "unescaped render.",
 ("wp-security-audit-log","xxe"):
   "tablepress-sensor.php:170 fires on a TablePress import requiring TablePress + an import-capable user "
   "(contributor+/admin). Above the subscriber/customer ceiling.",
}

sp = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(".")
rows = [l.rstrip("\n").split("\t") for l in (sp / "unread_wf2.tsv").read_text(encoding="utf-8").splitlines() if l.strip()]
counts = {}; missing = []
for slug, cls, f, ln in rows:
    reason = R.get((slug, cls))
    if not reason:
        missing.append((slug, cls, f, ln)); continue
    try:
        res = kb.mark_manual_fp(slug, f, int(ln), reason)
    except Exception as e:
        res = f"ERR:{e}"
    counts[res] = counts.get(res, 0) + 1
    if res not in ("moved", "already"):
        print(f"  [{res}] {slug} {f}:{ln} [{cls}]")
print("fp-close:", counts, f"(of {len(rows)} rows)")
if missing:
    print("!! NO REASON MAPPED for:", missing)
