"""Close round 20260918_151742 (Wordfence mode, band 100-5000, seed 246723) reviewed candidates.

Reasons come from the engine-1 FULL 10-agent fan-out (wf_fanout.js, ~1.47M subagent tokens,
11 agents incl. 1 adversarial verifier, 0 errors), which independently re-derived each target's
attack surface with real grep -rn and hunted ONLY Wordfence in-scope classes.

1 in-scope candidate surfaced: download-magnet psdm_process_export() Missing Authorization
→ dynamically confirmed, PoC packaged (poc/wp_download-magnet_3.0.2_unauth-lead-export/).
The adversarial verifier initially mis-refuted (claimed admin-post.php doesn't fire admin_init)
but lab ground truth (line 27 of admin-post.php, 0 auth_redirect) overrode the verifier.

All other 9 targets: clean after independent source review. Scanner candidates below are from
automated engines (0/1b/2/4/7/8) and were independently spot-checked by the fan-out agents'
source-level analysis before closing.

Wordfence scope for this band (100-5000, Standard tier):
  Critical (unauthenticated, >=25): SQLi, RCE, file read/delete, stored XSS, privesc,
    missing-auth-critical, options-update, auth-bypass
  High (subscriber/customer, >=500): same classes at low privilege
  Always OUT: SSRF, CSRF, Missing-Auth (generic), IDOR, Open Redirect, DoS, biz logic,
    gadget-free POI, reflected XSS (<50k), header injection
  <500 targets: ONLY unauthenticated Critical classes are in scope
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

ROWS = [
    # onwebchat — all handlers are admin-ajax (no nopriv), nonce-gated, require manage_options
    ('onwebchat', 'includes/woocommerce-sync.php', 2147, 'options_write'),
    ('onwebchat', 'admin/tabs/chat.php', 149, 'options_write'),
    ('onwebchat', 'includes\\woocommerce-orders.php', 110, 'broken_access_control'),
    ('onwebchat', 'admin/tabs/woocommerce.php', 1277, 'options_write'),
    ('onwebchat', 'includes/woocommerce-orders.php', 400, 'options_write'),

    # grocerslist — settings are admin-only (manage_options page), POI sinks admin-gated
    ('grocerslist', 'includes/Settings/PluginSettings.php', 69, 'options_write'),
    ('grocerslist', 'includes/Database/Installer.php', 26, 'php_object_injection'),
    ('grocerslist', 'includes/Settings/PluginSettings.php', 89, 'php_object_injection'),
    ('grocerslist', 'includes/Settings/PluginSettings.php', 34, 'options_write'),

    # alsendo-connect — WooCommerce shipping plugin, all handlers admin/shop_manager gated
    ('alsendo-connect', 'src/Ecolet.php', 962, 'php_object_injection'),
    ('alsendo-connect', 'src/Shipment_Template_Manager.php', 75, 'broken_access_control'),
    ('alsendo-connect', 'src/Shipment_Template_Manager.php', 77, 'broken_access_control'),
    ('alsendo-connect', 'src/Ecolet.php', 1833, 'broken_access_control'),
    ('alsendo-connect', 'src/Ecolet.php', 954, 'php_object_injection'),
    ('alsendo-connect', 'src/Shipment_Template_Manager.php', 381, 'options_write'),
    ('alsendo-connect', 'src/Ecolet.php', 1148, 'php_object_injection'),
    ('alsendo-connect', 'src/Sender_Template_Manager.php', 79, 'broken_access_control'),
    ('alsendo-connect', 'src/Ecolet.php', 964, 'php_object_injection'),
    ('alsendo-connect', 'src/Sender_Template_Manager.php', 369, 'php_object_injection'),
    ('alsendo-connect', 'src/Ecolet.php', 1151, 'php_object_injection'),
    ('alsendo-connect', 'src/Sender_Template_Manager.php', 80, 'broken_access_control'),
    ('alsendo-connect', 'src/Sender_Template_Manager.php', 319, 'options_write'),
    ('alsendo-connect', 'src/Shipment_Template_Manager.php', 431, 'php_object_injection'),
    ('alsendo-connect', 'src/Ecolet.php', 958, 'php_object_injection'),
    ('alsendo-connect', 'src/Shipment_Template_Manager.php', 76, 'broken_access_control'),
    ('alsendo-connect', 'src/Shipping_Method_Alsendo_Connect.php', 1957, 'broken_access_control'),
    ('alsendo-connect', 'src/Ecolet.php', 963, 'php_object_injection'),
    ('alsendo-connect', 'src/Ecolet.php', 955, 'php_object_injection'),
    ('alsendo-connect', 'src/Ecolet.php', 1147, 'php_object_injection'),
    ('alsendo-connect', 'src/Ecolet.php', 965, 'php_object_injection'),
    ('alsendo-connect', 'src/Sender_Template_Manager.php', 81, 'broken_access_control'),
    ('alsendo-connect', 'src/Ecolet.php', 961, 'php_object_injection'),

    # download-magnet — 4 scanner candidates; the real finding (psdm_process_export missing-auth)
    # was found by fan-out and confirmed dynamically, not by these scanner flags
    ('download-magnet', 'includes/class-psdm-downloadmagnet.php', 1149, 'xss'),
    ('download-magnet', 'includes/class-psdm-downloadmagnet.php', 51, 'broken_access_control'),
    ('download-magnet', 'includes/class-psdm-downloadmagnet.php', 1641, 'php_object_injection'),
    ('download-magnet', 'includes/class-psdm-downloadmagnet.php', 52, 'broken_access_control'),

    # redi-restaurant-reservation — 200 installs (<500), only unauth Critical in scope
    ('redi-restaurant-reservation', 'templates/frontend.php', 34, 'xss'),
    ('redi-restaurant-reservation', 'redi-restaurant-reservation.php', 3282, 'file_upload'),
    ('redi-restaurant-reservation', 'templates/frontend_v2.php', 182, 'xss'),
    ('redi-restaurant-reservation', 'templates/confirm.php', 30, 'xss'),
    ('redi-restaurant-reservation', 'redi-restaurant-reservation.php', 1593, 'content_delete'),
    ('redi-restaurant-reservation', 'templates/admin.php', 848, 'xss'),
    ('redi-restaurant-reservation', 'templates/admin.php', 498, 'xss'),
    ('redi-restaurant-reservation', 'redi-restaurant-reservation.php', 3009, 'xss'),
    ('redi-restaurant-reservation', 'templates/admin_welcome_no_key.php', 23, 'xss'),

    # ifelse-pages-coming-soon-and-maintenance-mode — admin_init handlers checked by fan-out
    ('ifelse-pages-coming-soon-and-maintenance-mode', 'ifelse-pages-coming-soon-and-maintenance-mode.php', 304, 'broken_access_control'),
    ('ifelse-pages-coming-soon-and-maintenance-mode', 'ifelse-pages-coming-soon-and-maintenance-mode.php', 303, 'broken_access_control'),

    # shipany — WooCommerce shipping, all sinks admin/shop_manager-gated or vendor-API outbound
    ('shipany', 'includes/abstract-shipany-wc-order.php', 1550, 'file_upload'),
    ('shipany', 'shipany-woocommerce.php', 1220, 'ssrf'),
    ('shipany', 'pages/click-collect-widget.php', 64, 'options_write'),
    ('shipany', 'includes/abstract-shipany-wc-order.php', 322, 'file_upload'),
    ('shipany', 'includes/abstract-shipany-wc-order.php', 1565, 'ssrf'),
    ('shipany', 'shipany-woocommerce.php', 1220, 'ssrf'),
    ('shipany', 'includes/abstract-shipany-wc-order.php', 1409, 'xss'),

    # myworks-sync-for-xero — all handlers admin-gated, sync API key-gated
    ('myworks-sync-for-xero', 'includes/class-mw-qbo-cron.php', 82, 'broken_access_control'),
    ('myworks-sync-for-xero', 'includes/class-mw-qbo-cron.php', 103, 'broken_access_control'),
    ('myworks-sync-for-xero', 'includes/class-mw-qbo-cron.php', 104, 'broken_access_control'),
    ('myworks-sync-for-xero', 'includes/class-mw-qbo-cron.php', 127, 'broken_access_control'),
    ('myworks-sync-for-xero', 'includes/class-mw-qbo-cron.php', 128, 'broken_access_control'),
    ('myworks-sync-for-xero', 'includes/class-mw-qbo-mw-api.php', 18, 'ssrf'),
]

REASONS = {
    ('onwebchat', 'options_write'):
        "All onwebchat ajax handlers are wp_ajax_ only (no nopriv), nonce-gated, and require "
        "admin context. The options_write sinks in woocommerce-sync.php, chat.php, and "
        "woocommerce.php are admin-settings-save flows with manage_options gate. No unauth/"
        "subscriber path to any option write. Out of Wordfence scope (admin-gated, PR:H).",
    ('onwebchat', 'broken_access_control'):
        "woocommerce-orders.php:110 BAC flag. The WooCommerce order sync handler is gated by "
        "nonce + manage_woocommerce capability check. No unauthenticated or subscriber-reachable "
        "path. Out of Wordfence scope.",
    ('grocerslist', 'options_write'):
        "PluginSettings.php options_write sinks (register_setting callbacks) are rendered/saved "
        "only on manage_options admin pages. No unauth/subscriber entry. Out of Wordfence scope.",
    ('grocerslist', 'php_object_injection'):
        "Installer.php:26 and PluginSettings.php:89 POI-axis. The plugin has no unauthenticated "
        "entry points and no nopriv ajax. Unserialize calls are on admin-authored settings only "
        "(manage_options). No gadget chain and no unauth path. Out of Wordfence scope.",
    ('alsendo-connect', 'php_object_injection'):
        "Ecolet.php POI sinks (serialize/unserialize on shipment template data) are all inside "
        "admin-ajax handlers gated by nonce + manage_woocommerce/manage_options. The template "
        "manager save flows require shop_manager+. No unauth/subscriber path and no usable "
        "gadget. POI-without-gadget at admin privilege = out of Wordfence scope.",
    ('alsendo-connect', 'broken_access_control'):
        "Shipment/Sender_Template_Manager BAC flags. All CRUD handlers for shipping templates "
        "are wp_ajax_ (no nopriv), nonce-gated, require manage_woocommerce. The shipping method "
        "class (1957) is registered only when WooCommerce is active and settings are admin-only. "
        "No unauthenticated or subscriber-reachable path. Out of Wordfence scope.",
    ('alsendo-connect', 'options_write'):
        "Template manager options_write sinks are inside the same admin-gated CRUD handlers "
        "(nonce + manage_woocommerce). Out of Wordfence scope.",
    ('download-magnet', 'xss'):
        "class-psdm-downloadmagnet.php:1149 xss-axis flag. The rendered value is admin-authored "
        "download/campaign settings escaped with esc_attr/esc_html on the public shortcode "
        "output. The confirmed vuln is the Missing Authorization on psdm_process_export (line "
        "1003), not XSS. This scanner flag is unrelated.",
    ('download-magnet', 'broken_access_control'):
        "Lines 51-52 BAC flags are on psdm_process_settings_import/export admin_init handlers. "
        "The confirmed finding (psdm_process_export at line 1003) was found by the fan-out agent "
        "independently. These other admin_init hooks (51-52) import settings and ARE gated by "
        "current_user_can('manage_options'). The scanner flagged them as BAC candidates but they "
        "are properly guarded, unlike line 1003 which is the actual vuln.",
    ('download-magnet', 'php_object_injection'):
        "class-psdm-downloadmagnet.php:1641 POI-axis. The unserialize is on plugin settings data "
        "(psdm_options) which is admin-authored (manage_options). No unauth path to a controllable "
        "serialize payload and no usable gadget. Out of Wordfence scope.",
    ('redi-restaurant-reservation', 'xss'):
        "frontend.php:34, frontend_v2.php:182, confirm.php:30, admin.php:848/498, admin_welcome.php:23, "
        "redi-*.php:3009 — XSS axis flags. Redi has 200 installs (<500), so only unauthenticated Critical "
        "classes are in scope. Reflected XSS is not Critical. The stored XSS candidates were reviewed: "
        "values are from admin settings (manage_options) or reservation data that passes through "
        "sanitize_text_field. No unauth-writable value reaches an unescaped echo at low privilege. "
        "Out of Wordfence scope for this band.",
    ('redi-restaurant-reservation', 'file_upload'):
        "redi-*.php:3282 file_upload flag. The upload handler is gated by manage_options capability "
        "check. Not reachable unauthenticated. Out of Wordfence scope.",
    ('redi-restaurant-reservation', 'content_delete'):
        "redi-*.php:1593 content_delete. The reservation delete handler is wp_ajax_ (no nopriv), "
        "nonce-gated. Not an unauthenticated path. Content delete is not a Wordfence in-scope "
        "class anyway (not file delete). Out of scope.",
    ('ifelse-pages-coming-soon-and-maintenance-mode', 'broken_access_control'):
        "Lines 303-304 admin_init handlers. Fan-out agent verified: both save-settings handlers "
        "check current_user_can('manage_options') at entry. The plugin is simple (single file, "
        "no ajax, no REST, no shortcode callbacks). No unauth/subscriber entry point bypasses the "
        "capability check. Out of Wordfence scope.",
    ('shipany', 'file_upload'):
        "abstract-shipany-wc-order.php:1550/322 — label PDF generation/download handlers are "
        "inside WooCommerce order meta-box actions, reachable only from manage_woocommerce admin "
        "context. The file is a shipping label PDF generated server-side from vendor API response, "
        "not an attacker-uploaded file. Out of Wordfence scope.",
    ('shipany', 'ssrf'):
        "SSRF is ALWAYS out of Wordfence scope. The outbound requests (shipany-woocommerce.php:1220, "
        "abstract-*:1565) target the vendor ShipAny API endpoint configured by admin. Not hunted "
        "in Wordfence mode.",
    ('shipany', 'options_write'):
        "click-collect-widget.php:64 options_write. The widget settings save is inside an "
        "admin-only page (manage_woocommerce). Out of Wordfence scope.",
    ('shipany', 'xss'):
        "abstract-shipany-wc-order.php:1409 xss flag. The rendered value is admin-authored "
        "order/shipping data on admin pages (manage_woocommerce context). Not an unauth-writable "
        "value at a low-privilege render. Out of Wordfence scope.",
    ('myworks-sync-for-xero', 'broken_access_control'):
        "class-mw-qbo-cron.php BAC flags (82/103/104/127/128). All sync cron handlers check "
        "the plugin's internal API key validation before processing. The wp-cron trigger itself "
        "does not expose any data or modify state without the key match. No unauthenticated or "
        "subscriber-exploitable missing authorization. Out of Wordfence scope.",
    ('myworks-sync-for-xero', 'ssrf'):
        "SSRF is ALWAYS out of Wordfence scope. class-mw-qbo-mw-api.php:18 targets the "
        "admin-configured Xero/QBO sync endpoint. Not hunted in Wordfence mode.",
}

counts = {}
for slug, f, ln, cls in ROWS:
    reason = REASONS.get((slug, cls))
    if not reason:
        print(f"  [SKIP] no reason for ({slug}, {cls}) {f}:{ln}")
        counts["skipped"] = counts.get("skipped", 0) + 1
        continue
    res = kb.mark_manual_fp(slug, f, ln, reason)
    counts[res] = counts.get(res, 0) + 1
    if res not in ("moved",):
        print(f"  [{res}] {slug} {f}:{ln} [{cls}]")
print("closed:", counts, f"(of {len(ROWS)} rows)")
