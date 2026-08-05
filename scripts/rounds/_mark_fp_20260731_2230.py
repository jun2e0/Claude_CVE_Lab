"""Round 2026-07-31 22:30 manual FP batch (band 50k-1M, seed 731012, 20 targets).

No new finding. Two things carried forward rather than closed silently:
  - worker's add_site pairing handshake is unauthenticated BY DESIGN in both listeners;
    recorded as a lead with exact references, explicitly NOT claimed as a finding.
  - metform's REST base is a dynamic method dispatcher behind permission_callback
    '__return_true'; free-version methods are all either capability-checked or inert,
    but the architecture makes every future get_*/post_* method unauthenticated by default.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

WORKER = (
    "worker (ManageWP Worker) 4.9.35. The plugin's whole purpose is remote administration, so it "
    "genuinely contains an RCE primitive — mmb_execute_php_code() at functions.php:443 is a bare "
    "eval($params['code']), dispatched from the 'execute_php_code' action "
    "(src/MWP/ServiceContainer/Production.php:88). The in-source comment claims it 'is not a "
    "security issue'; that claim was checked rather than accepted, and the gate holds: master "
    "requests run through MWP/EventListener/MasterRequest/AuthenticateRequest.php:68, which does "
    "$this->signer->verify($messageId, $signature, $publicKey) against the ManageWP public key "
    "stored at pairing time, and throws when no public key exists. The interactive pairing path "
    "(EventListener/PublicRequest/CommandListener.php:109-124) additionally requires a valid "
    "signature, current_user_can('activate_plugins'), a POST and a wp_create_nonce('sync-...') "
    "confirmation form.\n"
    "init.php:134 is not an open redirect: the fail-safe builds $siteUrl from "
    "get_option('siteurl') and only appends the local path portion of REQUEST_URI, so the host "
    "cannot be moved off-site; it only runs from the shutdown handler on a corrupt install.\n"
    "LEAD RECORDED, NOT CLAIMED — the 'add_site' pairing handshake is unauthenticated by design in "
    "BOTH listeners: AuthenticateRequest.php:41-43 returns early for it, and "
    "AuthenticateLegacyRequest.php:41-48 returns early unless a secureKey already exists AND the "
    "presented public key mismatches. So on a site where Worker is active but has never been "
    "connected (no secureKey, no publicKey), an add_site master request is accepted from anyone. "
    "That is the documented pairing window rather than a defect on its face, it is a long-standing "
    "property of this plugin, and I did NOT confirm dynamically what add_site grants or run CVE "
    "due diligence on it. Written down with exact line references so a future round can pick it "
    "up properly instead of rediscovering it."
)

METFORM = (
    "metform 4.1.8. Architectural note first, because it is the reason the individual methods "
    "matter: base/api.php:25-29 registers ONE REST route per subclass with "
    "'methods' => WP_REST_Server::ALLMETHODS and 'permission_callback' => '__return_true', then "
    "action() dispatches to $this->{strtolower($method).'_'.$request['action']}() whenever "
    "method_exists() says so. Because the call is made from inside the class, private and "
    "protected methods are reachable too. Every get_*/post_* method on a subclass is therefore "
    "unauthenticated unless it checks for itself — the default is open, not closed.\n"
    "Both subclasses were enumerated method by method. core/entries/api.php: 12 of the 16 "
    "handlers open with current_user_can('manage_options') (several also add "
    "wp_verify_nonce($nonce,'wp_rest')). The four that do not are benign in the free plugin — "
    "post_insert() is the public form submission the plugin exists for; get_paypal() and "
    "get_stripe() both fall through to \"return 'Pro needed'\" because "
    "\\MetForm_Pro\\Core\\Integrations\\Payment\\* is not shipped; get_views() is "
    "\"return $this->request->get_params()\", i.e. it echoes the caller's own input back.\n"
    "core/forms/api.php: all handlers carry manage_options except get_builder() and post_views(). "
    "post_views() only increments a counter. get_builder() is the interesting one because its "
    "sibling get_form_content() IS capability-checked — but it resolves to "
    "Builder::get_editor() (core/forms/builder.php:9), whose entire body is a "
    "wp_safe_redirect() to the Elementor edit screen; the redirect target is an admin URL that "
    "still demands authentication, and no form data is returned. Its one real effect is that "
    "get_post($form_id) returns null for a non-existent id and ->ID then fatals on PHP 8, i.e. an "
    "unauthenticated error condition, not a disclosure."
)

ZAPIER = (
    "zapier 1.5.3. The [OPEN] /token route is the credential-exchange endpoint and must be public: "
    "generate_token() calls wp_authenticate($username,$password) and returns WP_Error(401) before "
    "issuing anything. The issued JWT is signed with get_option('zapier_secret'), which activation "
    "sets to bin2hex(random_bytes(128)) — 256 hex chars from a CSPRNG.\n"
    "Verification is sound: get_user_from_token() calls JWT::decode(..., new Key($secret,'HS256')) "
    "with the algorithm pinned in code (no alg confusion, no alg:none) and checks iss against "
    "get_bloginfo('url'); determine_current_user() only consults it when User-Agent is exactly "
    "'Zapier', the X-Zapier-Auth header is present and the URI is a REST URI other than /token, "
    "and it returns the original $user untouched on any failure.\n"
    "Packaging note, not a vulnerability: the shipped package contains a complete second copy of "
    "itself under trunk/ (trunk/zapier.php + trunk/vendor/). trunk/zapier.php has no ABSPATH guard, "
    "but requesting it directly cannot do anything useful — it immediately require_once's the "
    "autoloader and then calls WordPress functions that do not exist outside WP, so the request "
    "ends in a fatal."
)

LOCO = (
    "loco-translate 2.8.7. Clears two needs_review carried from an earlier round, both mislabels.\n"
    "src/mvc/PostParams.php:46 is file_get_contents('php://input') + parse_str — reading the "
    "request body, a literal stream wrapper, nothing path-steerable.\n"
    "src/admin/file/HeadController.php:97 is wp_redirect($_SERVER['REQUEST_URI']), the "
    "post/redirect/get after a file save. It is self-referential (the path of the request being "
    "handled), and the whole controller is admin-only: AdminRouter registers every page with the "
    "'loco_admin' capability and only calls add_menu_page/add_submenu_page inside "
    "if ($user->has_cap($cap)), while AdminController::__construct() calls $this->auth() as well. "
    "Worth one line of hardening debt: wp_redirect rather than wp_safe_redirect on a value derived "
    "from the request is the shape that becomes an open redirect the moment the surrounding "
    "capability check moves."
)

TRUSTINDEX = (
    "wp-reviews-plugin-for-google (Trustindex). Three unauthenticated entry points, all reading "
    "review-widget configuration, none reaching a secret.\n"
    "REST trustindex/v1/get-widgets (permission_callback '__return_true') calls "
    "get_trustindex_widgets(), which uses the site's stored subscription id to fetch "
    "admin.trustindex.io/api/getWidgets and returns the decoded widget list. The subscription id "
    "itself is NOT echoed back; what is returned is the names/ids of review widgets whose content "
    "is rendered publicly on the site anyway. Two secondary effects worth naming rather than "
    "hiding: an anonymous caller can enumerate the site's widget configuration, and each call "
    "makes the site issue an outbound request to the vendor with no rate limit.\n"
    "/setup-complete returns booleans from 'trustindex-<platform>-widget-setted-up' options plus "
    "an admin URL. wp_ajax_list_trustindex_widgets is authenticated (no nopriv twin) and renders "
    "the same widget list with esc_html/esc_attr throughout. Below every venue's bar."
)

MESMERIZE = (
    "mesmerize-companion. Two authenticated-but-uncapped wp_ajax_ handlers, neither exploitable.\n"
    "extendthemes_get_remote_data_notifications -> getRemoteNotifications() fetches the theme "
    "vendor's notification feed into a transient; the URL is not request-derived.\n"
    "extendthemes_plugin_activation_url -> getPluginActivationURL() is the more interesting one: "
    "it takes $_REQUEST['plugin_file'] with no capability check and RETURNS "
    "wp_create_nonce('activate-plugin_'.$plugin_file) — a nonce-minting endpoint, the inverse of "
    "the mint-site rule this workspace keeps applying. It does not cross a boundary because "
    "WordPress nonces are bound to the calling user, and wp-admin's activation flow checks "
    "current_user_can('activate_plugins') INDEPENDENTLY of the nonce: a Subscriber receives a "
    "Subscriber-bound token that activation will still refuse, and an administrator CSRF'd into "
    "calling it gets the token in a JSON response the attacker's origin cannot read. It also "
    "rejects anything failing isPluginInstalled(). Hardening debt, not a finding."
)

HELLO_PLUS = (
    "hello-plus. wp_ajax_nopriv_helloplus_forms_lite_send_form is the public contact-form "
    "submission — nopriv by design, check_ajax_referer'd, post_id/queried_id filtered with "
    "FILTER_SANITIZE_NUMBER_INT. The form definition and its actions come from the site's own "
    "Elementor document, not from the request, so the caller chooses which published form to "
    "submit, not what it does."
)

SWEEP_CLEAN = (
    "Swept with guard_sweep --sensitive; no unguarded and no unauthenticated entry point. "
    "call-now-button reports 48/48 guarded; disable-admin-notices, cms-tree-page-view, vk-blocks "
    "and wp-force-ssl are fully guarded; hostinger-reach, image-prioritizer, speculation-rules, "
    "wp-pagenavi, simple-301-redirects, login-recaptcha, woocommerce-direct-checkout and "
    "anywhere-elementor expose no AJAX/REST/admin-post surface at all — zero entry points, which "
    "is not the same as zero guarded entry points."
)

BY_TARGET = {
    "worker": WORKER,
    "metform": METFORM,
    "zapier": ZAPIER,
    "loco-translate": LOCO,
    "wp-reviews-plugin-for-google": TRUSTINDEX,
    "mesmerize-companion": MESMERIZE,
    "hello-plus": HELLO_PLUS,
    "disable-admin-notices": SWEEP_CLEAN,
    "cms-tree-page-view": SWEEP_CLEAN,
    "vk-blocks": SWEEP_CLEAN,
    "wp-force-ssl": SWEEP_CLEAN,
    "simple-301-redirects": SWEEP_CLEAN,
    "anywhere-elementor": SWEEP_CLEAN,
    "woocommerce-direct-checkout": SWEEP_CLEAN,
    "call-now-button": SWEEP_CLEAN,
    "hostinger-reach": SWEEP_CLEAN,
    "image-prioritizer": SWEEP_CLEAN,
    "wp-pagenavi": SWEEP_CLEAN,
    "speculation-rules": SWEEP_CLEAN,
    "login-recaptcha": SWEEP_CLEAN,
}

ok = skipped = 0
for e in list(kb.load_findings()):
    t = e.get("target")
    if t not in BY_TARGET:
        continue
    if e.get("status") == "Confirmed":
        skipped += 1
        continue
    if kb.mark_manual_fp(t, e.get("file"), e.get("line"), BY_TARGET[t]) != "not_found":
        ok += 1

print(f"marked {ok} manual FP(s); kept {skipped} confirmed")
