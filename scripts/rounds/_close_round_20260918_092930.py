"""Close round 20260918_092930 (Wordfence mode, band 100-10000, seed 267231) reviewed candidates.

Reasons come from the engine-1 FULL 10-agent fan-out (wf_76415d9b-f55, 1,328,020 subagent tokens,
10/10 agents, 0 errors), which independently re-derived each target's attack surface with real grep -rn
and hunted ONLY Wordfence in-scope classes. 0 in-scope candidates surfaced across all 10 targets; every
recon candidate below (incl. the scanner's high-confidence rce/privesc/xss/content_delete flags) was
resolved as a scanner FP or a WPScan-only / out-of-scope class. Reasons keyed by (slug, scanner-class);
one mark_manual_fp call per KB record. Run AFTER the fan-out read, never to green the gate on unread rows.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

ROWS = [
    ('lovedbyai-seo-for-llms-and-ai-search', 'lovedbyai-plugin.php', 160, 'options_write'),
    ('lovedbyai-seo-for-llms-and-ai-search', 'includes\\settings-sync-service.php', 45, 'broken_access_control'),
    ('lovedbyai-seo-for-llms-and-ai-search', 'includes/manual-credentials-page.php', 38, 'options_write'),
    ('lovedbyai-seo-for-llms-and-ai-search', 'includes\\discovery-trigger-service.php', 62, 'broken_access_control'),
    ('lovedbyai-seo-for-llms-and-ai-search', 'lovedbyai-plugin.php', 1112, 'broken_access_control'),
    ('lovedbyai-seo-for-llms-and-ai-search', 'includes\\indexnow-service.php', 404, 'broken_access_control'),
    ('miniorange-secure-mcp-server', 'includes/common/repositories/class-store.php', 446, 'content_delete'),
    ('miniorange-secure-mcp-server', 'libraries/abilities/src/packs/core/support/class-post-duplicator.php', 596, 'file_upload'),
    ('miniorange-secure-mcp-server', 'includes/common/repositories/class-store.php', 494, 'content_delete'),
    ('miniorange-secure-mcp-server', 'includes/common/repositories/class-nhi-store.php', 723, 'content_delete'),
    ('miniorange-secure-mcp-server', 'includes/common/repositories/class-nhi-store.php', 225, 'content_delete'),
    ('miniorange-secure-mcp-server', 'includes/common/repositories/class-store.php', 507, 'content_delete'),
    ('clonable', 'views/SettingsView.php', 60, 'xss'),
    ('clonable', 'views/EmailTranslationsView.php', 54, 'xss'),
    ('clonable', 'views/SettingsView.php', 117, 'xss'),
    ('clonable', 'views/LanguageTagView.php', 169, 'xss'),
    ('clonable', 'traits/HasSections.php', 25, 'xss'),
    ('clonable', 'traits/HasSections.php', 21, 'xss'),
    ('clonable', 'services/SubfolderService.php', 138, 'xss'),
    ('fancy-elements-for-avada', 'inc/admin/class-fea-admin.php', 693, 'php_object_injection'),
    ('martins-link-network', 'martinsLinkNetwork.php', 1249, 'options_write'),
    ('martins-link-network', 'martinsLinkNetwork.php', 188, 'options_write'),
    ('gembooking', 'includes\\classes\\recurring-handler.php', 24, 'broken_access_control'),
    ('gembooking', 'addons/woocommerce/product-linker.php', 286, 'php_object_injection'),
    ('gembooking', 'addons/webhook/api/webhooks-controller.php', 198, 'php_object_injection'),
    ('gembooking', 'includes/api/qr-controller.php', 95, 'xss'),
    ('gembooking', 'addons/webhook/api/webhooks-controller.php', 190, 'php_object_injection'),
    ('gembooking', 'includes/api/customer-profile-controller.php', 80, 'privilege_escalation'),
    ('gembooking', 'includes/integrations/abstract-provider.php', 96, 'php_object_injection'),
    ('gembooking', 'addons/woocommerce/product-linker.php', 287, 'php_object_injection'),
    ('gembooking', 'addons/booking-form/api/forms-controller.php', 553, 'rce'),
    ('gembooking', 'includes\\api\\integrations-controller.php', 796, 'broken_access_control'),
    ('gembooking', 'addons/email/admin/settings.php', 114, 'options_write'),
    ('gembooking', 'includes/classes/host.php', 44, 'php_object_injection'),
    ('gembooking', 'addons/webhook/api/webhooks-controller.php', 203, 'php_object_injection'),
    ('gembooking', 'includes/api/qr-controller.php', 89, 'header_injection'),
    ('gembooking', 'includes/database/exception-model.php', 631, 'php_object_injection'),
    ('gembooking', 'includes/database/exception-model.php', 451, 'php_object_injection'),
    ('gembooking', 'includes/customize.php', 261, 'options_write'),
    ('gembooking', 'addons/booking-form/api/forms-controller.php', 821, 'php_object_injection'),
    ('gembooking', 'addons/webhook/api/webhooks-controller.php', 194, 'php_object_injection'),
    ('gembooking', 'includes/admin/settings.php', 242, 'options_write'),
    ('gembooking', 'includes/admin/settings.php', 237, 'options_write'),
    ('woo-retailcrm', 'include/class-wc-retailcrm-base.php', 1809, 'php_object_injection'),
    ('include-klaviyo-for-elementor-pro', 'include-elementor-klaviyo.php', 165, 'broken_access_control'),
    ('include-klaviyo-for-elementor-pro', 'include-elementor-klaviyo.php', 166, 'broken_access_control'),
    ('include-klaviyo-for-elementor-pro', 'include-elementor-klaviyo.php', 169, 'options_write'),
    ('wsp-mcp-ai-agents-connector', 'includes/admin/connection-page.php', 201, 'options_write'),
    ('wsp-mcp-ai-agents-connector', 'includes/server/class-mcp-server.php', 232, 'rce'),
    ('wsp-mcp-ai-agents-connector', 'includes/server/class-mcp-server.php', 189, 'header_injection'),
]

REASONS = {
    ('lovedbyai-seo-for-llms-and-ai-search', 'options_write'):
        "update_option of security-relevant options (geoguru_secret_token/site_id/optimization_method/brand_*) "
        "occurs only in the settings REST handler (manage_options via iframe-token permission_callback), "
        "manual-credentials-page (manage_options + nonce), settings-sync (secret-token bearer, single allowlisted "
        "bool only), and default-config seeding at activation. No unauth/subscriber-reachable arbitrary option write.",
    ('lovedbyai-seo-for-llms-and-ai-search', 'broken_access_control'):
        "The server-to-server REST endpoints (settings-sync / discovery-trigger / indexnow-config, and the "
        "trigger-discovery content dump) have permission_callback='__return_true' (the sweep's flags) BUT each "
        "handler enforces hash_equals against the per-site geoguru_secret_token + a site_id match in-handler; "
        "discovery-trigger is now gated in v1.7.29 (its own comment admits it was formerly open), and settings-sync "
        "only touches one allowlisted bool. The per-site secret is not knowable at unauth/subscriber, so these are "
        "not unauth-reachable missing-authorization findings.",
    ('miniorange-secure-mcp-server', 'content_delete'):
        "The store/NHI delete methods (class-store / class-nhi-store) are called only from manage_options-gated NHI/"
        "audit REST controllers (Abstract_Admin_Controller::check_permission) or the OAuth-bearer MCP ability layer "
        "(each ability wrap_permission -> current_user_can). Not reachable at unauth/subscriber. Arbitrary Content "
        "Deletion is also an 'all-other >=50,000' class = OUT for this <50k standard-tier band regardless.",
    ('miniorange-secure-mcp-server', 'file_upload'):
        "The media-uploader ability (packs/core/support) requires current_user_can('upload_files') (Author+, "
        "mid-level PR:H = OUT), validates real content via wp_check_filetype_and_ext + get_allowed_mime_types "
        "(client-declared extension/type untrusted), and SSRF-guards remote fetch to public URLs. No unauth/"
        "subscriber upload->RCE path; safe-filetype + privileged = out of Wordfence scope.",
    ('clonable', 'xss'):
        "The flagged rows are admin settings-page views (SettingsView / EmailTranslationsView / LanguageTagView, "
        "HasSections trait, SubfolderService) rendered on manage_options / edit_posts-gated admin screens, and "
        "front-end shortcodes that echo admin-configured option values (self/admin/reflected = OUT for the <50k "
        "band). The only unauth write surface (REST /search/cache) passes every client string through "
        "sanitize_text_field and is rendered as application/json consumed by fuse.js. No unauth/subscriber-writable "
        "value reaches an unescaped server-side HTML echo.",
    ('fancy-elements-for-avada', 'php_object_injection'):
        "class-fea-admin.php:693 POI-axis writer sink. The plugin has ZERO $wpdb and persists only via the Options "
        "API (fea_settings/preferences) behind current_user_can('manage_options') + nonce with keys whitelisted "
        "against get_all(); there is no request-driven native unserialize on any unauth path and no usable gadget. "
        "POI-without-gadget + admin-gated = out of Wordfence scope.",
    ('martins-link-network', 'options_write'):
        "The two update_option calls write only martinslinknetwork_version (the MAADNE_LINK_NETWORK_VERSION "
        "constant) and martinslinknetwork_key (the vendor-issued API key from the LexonRank response). Neither "
        "takes request input nor touches a security-relevant WP option; not attacker-controllable.",
    ('gembooking', 'broken_access_control'):
        "recurring-handler is an internal cron/scheduler handler; integrations-controller oauth/webhook routes are "
        "unauth provider callbacks (SSRF/CSRF surface, OUT). The booking nopriv handlers rely on a site-wide public "
        "nonce the code itself calls 'no real protection', but the sensitive handler (fetch_booking_by_id / "
        "get_manage_booking) re-checks ownership via a BookingToken/BookingActionPermissions HMAC. Missing-"
        "Authorization / weak-CSRF WITHOUT consequential CIA impact = out of Wordfence scope.",
    ('gembooking', 'php_object_injection'):
        "engine7 POI-axis writer sinks (product-linker / webhooks-controller / abstract-provider / host / "
        "exception-model / forms-controller). All maybe_unserialize hits are on DB meta reached only in admin-only "
        "controllers; no request-driven native unserialize at unauth and no usable gadget in the plugin/vendor "
        "tree. POI-without-gadget = out of Wordfence scope.",
    ('gembooking', 'xss'):
        "qr-controller:95: the booking/lead render paths (booking-form render_email_responses, notify_comment) "
        "esc_html() every label+value and admin views are React JSON. Any QR-endpoint output is at most reflected "
        "(OUT for the <50k standard band). No unauth/subscriber-writable stored value reaches an unescaped "
        "server-side HTML echo.",
    ('gembooking', 'privilege_escalation'):
        "customer-profile-controller:80 magic-login: the signature = hash_hmac('sha256','gembk-login|'+payload+'|'"
        "+pass_frag, wp_salt('auth')) is unforgeable, compared with hash_equals, expiry-bounded, single-use "
        "(INSERT IGNORE nonce), and may_auto_login BLOCKS edit_posts/manage_options/staff/manager roles. No "
        "wp_set_auth_cookie/add_role/add_cap/update_user_meta(capabilities) reachable unauth. No privilege escalation.",
    ('gembooking', 'rce'):
        "forms-controller:553 'rce' axis is a maybe_unserialize/POI on an admin-only controller path; grep for "
        "call_user_func/$$/extract/eval/create_function with request input finds none reaching unauth. The unauth "
        "form upload uses wp_handle_upload with a mime allowlist (jpg/png/gif/webp/pdf/doc/docx), size cap and rate "
        "limit and no attacker-chosen destination -> no executable extension. No unauthenticated RCE.",
    ('gembooking', 'options_write'):
        "The 29 update_option/update_site_option sites are all in admin-gated settings/customize/onboarding "
        "handlers (verified manage_options + nonce on settings.php, customize.php, email/admin/settings.php). The "
        "only unauth post-meta write is render_item incrementing _gembk_form_views (a view counter). No security-"
        "relevant option is writable unauthenticated.",
    ('gembooking', 'header_injection'):
        "qr-controller:89 header set. Header Injection / CORS is NOT a Wordfence in-scope class (always OUT per the "
        "crosshair), and the value is not attacker-controlled into a security-relevant response header regardless. "
        "Out of Wordfence scope.",
    ('woo-retailcrm', 'php_object_injection'):
        "class-wc-retailcrm-base.php:1809 POI axis. The only call_user_func_array (proxy.php) dispatches to a fixed "
        "internal $this->retailcrm object with internally-set method names (no request input); maybe_unserialize "
        "hits are on admin/settings data. No request-driven native unserialize at unauth and no usable gadget. "
        "POI-without-gadget = out of Wordfence scope.",
    ('include-klaviyo-for-elementor-pro', 'broken_access_control'):
        "wp_ajax_nopriv_update_dismiss_status -> update_dismiss_status_ajax writes update_option('tho-klaviyo-"
        "isdismiss', $_POST['isdismiss']) with no nonce/capability, but the option KEY is hardcoded/benign (an "
        "admin-notice dismissal flag) and the VALUE is read back only inside a loose-comparison guard and is NEVER "
        "echoed. Missing-Authorization WITHOUT consequential CIA impact = out of Wordfence scope (WPScan-only).",
    ('include-klaviyo-for-elementor-pro', 'options_write'):
        "Same handler: the attacker controls only the VALUE of the FIXED benign key 'tho-klaviyo-isdismiss', not "
        "the option NAME, so this is NOT Arbitrary Options Update (which requires overwriting a security-relevant "
        "option such as default_role/users_can_register/admin_email). The single option written is not security-"
        "relevant and its value is never rendered. Out of scope.",
    ('wsp-mcp-ai-agents-connector', 'options_write'):
        "connection-page.php:201: update_option is reachable only via admin_post_wsp_mcp_toggle_oauth "
        "(manage_options + nonce), tools carrying capability manage_options, and API-key regeneration "
        "(manage_options + nonce). No unauth/subscriber path to update_option of a security-relevant option.",
    ('wsp-mcp-ai-agents-connector', 'rce'):
        "class-mcp-server.php:232 is the MCP tool-call dispatch (tool -> WP Ability). No eval/system/exec/shell_exec/"
        "call_user_func-on-input/extract/$$/unserialize in the server or abilities; uploads use media_handle_sideload "
        "(wp_check_filetype_and_ext rejects PHP) gated capability 'upload_files' = Author/Editor+ (mid-level = OUT). "
        "Subscriber holds no privileged cap, so no unauth/subscriber RCE.",
    ('wsp-mcp-ai-agents-connector', 'header_injection'):
        "class-mcp-server.php:189 header set. Header Injection / CORS is NOT a Wordfence in-scope class (always OUT "
        "per the crosshair). Out of Wordfence scope.",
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
