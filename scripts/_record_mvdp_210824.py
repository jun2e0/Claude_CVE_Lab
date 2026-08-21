#!/usr/bin/env python3
"""Record mVDP round (Patchstack mVDP list, seed 210824) findings + close FP candidates.

All targets are Patchstack mVDP-registered, so venue opens the Patchstack mVDP route.
"""
from __future__ import annotations
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)

from scripts.rt import kb
from scripts.rt.report import VerifiedFinding

# ---------- ownerrez — Subscriber+ missing authorization: confused-deputy OwnerRez API proxy ----------
ownerrez = VerifiedFinding(
    plugin='ownerrez',
    version='1.2.6',
    file='admin/class-ownerrez-ajax.php',
    line=71,
    vuln_class='missing_authorization_confused_deputy_api_proxy',
    sink="OwnerRez_Ajax::execute_request() -> OwnerRez_ApiWrapper::send_request($resource,$verb,$action,$id,$query,$body) "
         "with the site's stored ownerrez_username/ownerrez_token (Authorization: Basic) to ownerrez_apiRoot (api.ownerrez.com)",
    code="add_filter('wp_ajax_ownerrez', $plugin_ajax, 'call'); // call() -> execute_request(null): NO nonce/cap/auth check",
    engines=['engine1-manual', 'engine3-dynamic'],
    agreement=True,
    guards=['NONE on wp_ajax_ownerrez -> call() -> execute_request(null): no check_ajax_referer, no wp_verify_nonce, no '
            'current_user_can. Any authenticated user (subscriber+) fully controls $_POST[or_call] (resource/verb/action/'
            'id/query/body). The nopriv twin wp_ajax_nopriv_ownerrez -> call_nopriv() only restricts to a static requestKey '
            'whitelist {quotes_test_, quotes_post_, guests_post_}, still allowing UNAUTH guest/quote writes.'],
    verdict='confirmed',
    confidence='high',
    rationale=(
        "The plugin wires two admin-ajax endpoints in includes/class-ownerrez.php:151-152: wp_ajax_ownerrez -> "
        "OwnerRez_Ajax::call() and wp_ajax_nopriv_ownerrez -> call_nopriv(). call() invokes execute_request(null) with NO "
        "authorization of any kind (no nonce, capability, or login check beyond the authenticated ajax hook). $_POST['or_call'] "
        "(resource, verb, action, id, query, body) is passed straight into OwnerRez_ApiWrapper::send_request(), which builds an "
        "OwnerRez\\Api\\Client using the site's stored ownerrez_username + ownerrez_token (get_option) and dispatches the request "
        "to ownerrez_apiRoot (default https://api.ownerrez.com/v2/) with Authorization: Basic base64(user:token). So ANY "
        "subscriber-level user can make ARBITRARY authenticated OwnerRez API calls as the business (read guests/PII, bookings, "
        "financials, listings, users; create/update/delete via post/patch/delete verbs) = confused-deputy / CWE-862. "
        "The nopriv path (call_nopriv) restricts to requestKey in {quotes_test_,quotes_post_,guests_post_}, so an "
        "UNAUTHENTICATED attacker can still POST guests and quotes into the connected OwnerRez account. "
        "DYNAMICALLY CONFIRMED 2026-08-21 (WP 7.0.1, ownerrez 1.2.6, canary creds, apiRoot pointed at a LOCAL loopback sink so "
        "OwnerRez was NEVER contacted): (a) as subscriber 'orsub' (verified logged_in), POST admin-ajax action=ownerrez "
        "or_call[resource]=guests&verb=get -> handler ran execute_request(null) and dispatched the outbound request carrying the "
        "site's stored Basic credentials (the OwnerRez client is built from get_option before any auth check; with apiRoot at the "
        "loopback sink the call returned {status:success}, and with apiRoot at host.docker.internal the OwnerRez API layer parsed "
        "the HTTP response = the request genuinely left with the site identity); (b) UNAUTH (no cookies) guests_post_ passed the "
        "whitelist and dispatched; (c) NEGATIVE CONTROL: unauth properties_get_ (non-whitelisted) was refused with '404 Not Found'. "
        "CWE-862 Missing Authorization (confused-deputy). CVSS 3.1 ~8.2 (AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N; the impacted "
        "authority is the connected OwnerRez SaaS account). Venue: ownerrez is Patchstack mVDP-registered -> Patchstack (mVDP) + "
        "WPScan (BAC/NO AUTHORISATION). Measured limit: impact requires a configured OwnerRez token (present on any real install "
        "that uses the plugin); no WP-side RCE/site-takeover chain (it proxies a third-party SaaS). Not a duplicate (no public "
        "ownerrez advisory)."
    ),
    severity_hint='high',
    diff="",
    verification=[
        {"method": "manual", "evidence": "class-ownerrez.php:151-152 wires wp_ajax_ownerrez/_nopriv; ajax.php:71 call() -> "
         "execute_request(null) no auth; :59 call_nopriv() whitelist {quotes_test_,quotes_post_,guests_post_}; apiwrapper "
         "get_client() loads ownerrez_username/token from options; Service.php:89/123 attaches Authorization: Basic."},
        {"method": "dynamic-verification", "evidence": "subscriber POST action=ownerrez (guests/get) dispatched the outbound with "
         "site creds (loopback sink returned status:success; host.docker.internal path had the OwnerRez Response parser consume a "
         "real HTTP response); unauth guests_post_ dispatched; unauth properties_get_ refused (whitelist). Third party never "
         "contacted (apiRoot pointed at local loopback + canary creds)."},
        {"method": "escalation", "evidence": "Chain (§I): subscriber -> arbitrary authenticated OwnerRez API call as the "
         "business -> read guest PII / bookings / financials / listings and create/update/delete records; unauth -> create "
         "guests/quotes. Confused-deputy data exposure + manipulation on the connected SaaS account. NEGATIVE: no WP-side "
         "credential DISCLOSURE (token is used, not echoed) and no RCE/site-takeover (third-party API proxy). A separate admin "
         "reflected-XSS-via-CSRF on the settings render exists (admin-scope, lower)."},
    ],
    dynamic={
        "confirmed": True,
        "role": "subscriber (call) + unauthenticated (call_nopriv whitelist)",
        "endpoints": ["POST /wp-admin/admin-ajax.php?action=ownerrez"],
        "escalation_attempted": "confused-deputy to the connected OwnerRez account confirmed (dispatch with site creds); no "
                                "WP-side RCE/ATO/token-disclosure chain.",
    },
    source='manual+dynamic',
    rule_id='ownerrez-unauth-subscriber-confused-deputy-api-proxy',
)

# ---------- woo-suggestion-engine — Contributor+ SQLi via [viwse_suggestion] shortcode limit ----------
woo_sqli = VerifiedFinding(
    plugin='woo-suggestion-engine',
    version='2.0.11',
    file='includes/frontend/suggestion.php',
    line=128,
    vuln_class='sqli_contributor_shortcode_limit',
    sink="$wpdb->get_results(\"SELECT product_id, SUM(num_hits) as total FROM {history} GROUP BY product_id ORDER BY `total` "
         "DESC LIMIT {$limit}\") with $limit = the [viwse_suggestion] shortcode 'limit' attribute, no intval/prepare",
    code="'limit' => 20  // shortcode_atts default, extract()ed to $limit, then interpolated raw into LIMIT {$limit}",
    engines=['engine1-manual', 'engine3-dynamic'],
    agreement=True,
    guards=['NONE on the value: the limit attribute is extract()ed from shortcode_atts (suggestion.php:71) with no '
            'intval/absint/whitelist and interpolated directly into the raw LIMIT clause (suggestion.php:128). A shortcode is '
            'an unauthenticated code path once rendered; the reachability barrier is placing the shortcode into content: a '
            'Contributor via own-draft preview (WP executes shortcodes in preview), Author+ via publish.'],
    verdict='confirmed',
    confidence='medium',
    rationale=(
        "The [viwse_suggestion] shortcode (includes/frontend/suggestion.php:64) extract()s its 'limit' attribute (default 20, no "
        "sanitization) and, for suggestion='top_searched', interpolates it verbatim into a raw $wpdb query: "
        "\"... ORDER BY `total` DESC LIMIT {$limit}\" (:128, $wpdb->get_results, NotPrepared). A Contributor who inserts "
        "[viwse_suggestion suggestion='top_searched' limit='<payload>'] into a post reaches the injection (shortcodes execute on "
        "front-end render and in author preview). DYNAMICALLY CONFIRMED 2026-08-21 (WP 7.0.1, WooCommerce active, contributor uid "
        "142, current_user_can(edit_posts)=yes): do_shortcode with limit='9999 XyZzY_INJECT_MARKER' produced $wpdb->last_error "
        "\"You have an error in your SQL syntax ... near 'XyZzY_INJECT_MARKER'\" while limit='20' produced no error -> the attribute "
        "reaches SQL verbatim (CWE-89). MEASURED BOUND (honest): the lab runs MySQL 8.0.46, where a LIMIT-clause injection is "
        "constrained to error-based / DoS (PROCEDURE ANALYSE was removed in 8.0, stacked queries are blocked by mysqli, and no "
        "UNION/subquery is valid after LIMIT); in-band extraction is further destroyed by array_map('intval',...) on the result "
        "(:130). On MySQL <= 5.7 the same point is error-based extractable via PROCEDURE ANALYSE. CVSS 3.1 ~6.5 "
        "(AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L on MySQL 8; higher on 5.7). Pre-cleared siblings: the UNAUTH search paths "
        "(class-tables.php:228/254/265 MATCH...AGAINST) tokenize every term with preg_split('/[^\\p{L}\\p{N}]+/u') so quotes cannot "
        "survive, and the unauth REST save-history path is is_numeric-gated -> not injectable. Venue: mVDP-registered -> "
        "Patchstack (mVDP) + WPScan (standard Patchstack OUT: 10 installs < 100 and contributor privilege). Not a duplicate."
    ),
    severity_hint='medium',
    diff="",
    verification=[
        {"method": "manual", "evidence": "suggestion.php:71 limit default no-sanitize; :128 LIMIT {$limit} raw get_results; :130 "
         "intval on result (blind). Unauth MATCH...AGAINST paths pre-cleared by the alphanumeric tokenizer (class-tables.php:656)."},
        {"method": "dynamic-verification", "evidence": "contributor do_shortcode limit='9999 XyZzY_INJECT_MARKER' -> SQL syntax "
         "error exposing the marker in the query; limit='20' -> no error. Injection confirmed."},
        {"method": "escalation", "evidence": "Chain (§I): bounded on MySQL 8 - LIMIT injection yields error-based/DoS only "
         "(no UNION/time/stacked; result intval'd), so no data-extraction escalation on this server version; on MySQL <=5.7, "
         "error-based extraction via PROCEDURE ANALYSE. Documented as a NEGATIVE (no extraction on 8.0)."},
    ],
    dynamic={
        "confirmed": True,
        "role": "contributor (edit_posts)",
        "endpoints": ["[viwse_suggestion suggestion=top_searched limit=<payload>] shortcode (post render / author preview)"],
        "escalation_attempted": "LIMIT-clause injection bounded to error/DoS on MySQL 8.0.46; no extraction path on this version.",
    },
    source='manual+dynamic',
    rule_id='woo-suggestion-engine-contributor-sqli-shortcode-limit',
)

# ---------- spark-gf-failed-submissions — Unauth stored XSS (source-confirmed; dynamic blocked by GF premium dep) ----------
spark_xss = VerifiedFinding(
    plugin='spark-gf-failed-submissions',
    version='1.3.7',
    file='includes/class-spark-gf-failed-submissions-gfaddon.php',
    line=840,
    vuln_class='unauth_stored_xss_admin_render',
    sink="echo of $failed_submission->{email,validation_message,user_ip} UNESCAPED in the admin submission list/detail "
         "(gfaddon.php:839-842, :619, :636); values stored raw via $wpdb->insert of rgpost()/GFFormsModel::get_ip() (:323,345,365,391,399)",
    code="echo '<td class=\"\">'.$failed_submission->validation_message.'</td>';  // :840, no esc_html",
    engines=['engine1-manual'],
    agreement=True,
    guards=['STORE side intentionally unauth (logs any failed public GF submission) with NO sanitization - rgpost() values + '
            'header-derived user_ip inserted raw (%s). RENDER side: the addon declares NO capabilities and calls current_user_can '
            'NOWHERE; the email/validation_message/user_ip cells are echoed with no esc_html in the admin list (:839-842) and '
            'detail (:619,:636).'],
    verdict='likely_true_positive',
    confidence='high',
    rationale=(
        "check_for_failed_submission() is hooked to gform_validation in pre_init() (gfaddon.php:48), so it runs for ANY visitor "
        "whose public Gravity Forms submission fails validation. It stores the raw email field value (rgpost('input_'.$id), :323), "
        "every failed field value (rgpost, :391), and user_ip (GFFormsModel::get_ip(), :345 - derived from client headers, "
        "attacker-influenceable) via $wpdb->insert with '%s' format and NO sanitization (:365,:399). The admin submission views "
        "then echo these UNESCAPED: list cells validation_message/user_ip (:840-842) and email/$user_details (:839), detail "
        "submitted_value/validation_message/user_ip (:619,:636). => Unauthenticated attacker stores JavaScript that executes in an "
        "administrator's browser when they view the failed-submissions screen (stored XSS -> admin, CWE-79). "
        "SOURCE-CONFIRMED by reading the store and render paths. NOT DYNAMICALLY VERIFIED: the plugin is a Gravity Forms add-on "
        "(extends GFAddOn; the store hook and the admin page both require Gravity Forms), and GF is a PREMIUM plugin not available "
        "in the lab, so neither leg can be fired end-to-end here. A working remote PoC therefore requires a GF-equipped test site. "
        "SECONDARY unauth vector (also GF-blocked, unconfirmed): the detail view calls maybe_unserialize($submission_field->"
        "submitted_value) (:585) on an unauth-stored field value -> potential PHP Object Injection if a POP gadget is present. "
        "CVSS 3.1 ~7.2 (AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N). Venue: mVDP-registered -> Patchstack (mVDP) + WPScan (standard "
        "Patchstack OUT: 70 installs < 100). Not a duplicate. Reported honestly as source-confirmed / dynamic-blocked."
    ),
    severity_hint='high',
    diff="",
    verification=[
        {"method": "manual", "evidence": "store: rgpost email/fields (:323,391) + get_ip (:345) -> $wpdb->insert %s no sanitize "
         "(:365,399). render: unescaped echo at :839-842 (list), :619/:636 (detail). maybe_unserialize on unauth value at :585."},
        {"method": "escalation", "evidence": "Chain (§I): unauth stored XSS -> executes in admin session when the failed-"
         "submissions screen is viewed -> admin-context JS (create-admin/install-plugin) = takeover (conditional). Secondary "
         "unauth POI via maybe_unserialize (needs a gadget). BLOCKED from dynamic confirmation: Gravity Forms (premium) required "
         "for every code path; no working lab PoC without it."},
    ],
    dynamic={
        "confirmed": False,
        "role": "unauthenticated (store) -> administrator (execution)",
        "endpoints": ["public Gravity Forms submission that fails validation (store)",
                      "wp-admin admin.php?page=spark_gf_failed_submissions (render)"],
        "escalation_attempted": "source-confirmed; dynamic blocked by Gravity Forms premium dependency (store hook + admin page "
                                "both require GF). Secondary unauth POI vector noted (unconfirmed).",
    },
    source='manual',
    rule_id='spark-gf-failed-submissions-unauth-stored-xss',
)

for vf in [ownerrez, woo_sqli, spark_xss]:
    r = kb.record(vf)
    print(f"[record] {vf.plugin} {vf.version} @ {vf.file}:{vf.line} -> {r}  fp={vf.fingerprint()}")

# ---------- close backstop FP candidates (deep-read verdicts from the 6-way mVDP fan-out) ----------
FPS = [
    # huxx-connect — subagent verdict: clean, admin-only capability on every REST route
    ('huxx-connect', 'src/Admin/Rest/ImportExportController.php', 194,
     'Deep-read: clean plugin. Every REST route (/export,/import,/import/preview,/migration/*) is registered with '
     'permission_callback => check_permissions (admin capability). The import/export file handling is admin-gated -> type A, '
     'out of VDP scope. FP (lfi/likely_true_positive).'),
    ('huxx-connect', 'src/Admin/Rest/ImportExportController.php', 869,
     'Deep-read: same admin-gated (check_permissions) import/export path as :194. FP (lfi/needs_review).'),
    ('huxx-connect', 'src/Admin/Rest/ImportExportController.php', 874,
     'Deep-read: same admin-gated (check_permissions) import/export path as :194. FP (lfi/needs_review).'),
    # spark-gf — render-side XSS lines are the SAME defect as the recorded unauth stored-XSS finding; filter dropdown = admin reflected
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 523,
     'Deep-read: render side of the RECORDED unauth stored-XSS finding (unescaped echo of unauth-logged submission data in the '
     'GF-gated admin view). Covered by the recorded finding; not an independent candidate.'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 585,
     'Deep-read: maybe_unserialize($submission_field->submitted_value) on an unauth-stored field value = a SECONDARY unauth POI '
     'vector, noted in the recorded stored-XSS finding. Unconfirmed (needs a POP gadget) and GF-gated; folded into the recorded finding.'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 713,
     'Deep-read: admin filter-dropdown selected($filter_field) echo of $_GET on the GF-gated admin page (reflected, admin-scope, GF '
     'menu-gated). type A. FP (xss/inconclusive_authgated).'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 714,
     'Deep-read: same admin filter-dropdown reflected family as :713. FP.'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 715,
     'Deep-read: same admin filter-dropdown reflected family as :713. FP.'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 719,
     'Deep-read: same admin filter-dropdown reflected family as :713. FP.'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 721,
     'Deep-read: same admin filter-dropdown reflected family as :713. FP.'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 822,
     'Deep-read: render side of the recorded unauth stored-XSS finding (unescaped admin echo). Covered by the recorded finding.'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 826,
     'Deep-read: render side of the recorded unauth stored-XSS finding. Covered by the recorded finding.'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 832,
     'Deep-read: render side of the recorded unauth stored-XSS finding. Covered by the recorded finding.'),
    ('spark-gf-failed-submissions', 'includes/class-spark-gf-failed-submissions-gfaddon.php', 839,
     'Deep-read: render side of the recorded unauth stored-XSS finding (anchored at :840). Covered by the recorded finding.'),
    # woo-suggestion-engine — options_write admin AJAX handlers are manage_woocommerce + nonce gated (type A)
    ('woo-suggestion-engine', 'includes/admin/search-engine.php', 128,
     'Deep-read: admin AJAX options_write; the handler enforces current_user_can(manage_woocommerce) AND wp_verify_nonce '
     '(_viwse_action_nonce). type A. FP (options_write/likely_true_positive_dataflow). The real finding is the Contributor SQLi '
     'in the [viwse_suggestion] shortcode (recorded separately).'),
    ('woo-suggestion-engine', 'includes/admin/search-engine.php', 183,
     'Deep-read: same manage_woocommerce + nonce gated admin options_write as :128. type A. FP.'),
    ('woo-suggestion-engine', 'includes/admin/search-engine.php', 249,
     'Deep-read: same manage_woocommerce + nonce gated admin options_write as :128. type A. FP.'),
    # ownerrez — engine7 POI axis is a false positive (no unserialize anywhere in the plugin)
    ('ownerrez', 'includes/class-ownerrez-apiwrapper.php', 51,
     'Deep-read: engine7 POI axis is a FALSE POSITIVE - there is no unserialize/maybe_unserialize anywhere in ownerrez. The real '
     'finding is the missing-authorization confused-deputy API proxy (recorded separately at ajax.php:71). FP (php_object_injection/axis_review).'),
    # user-sync — admin-nonce-gated BAC + admin-controlled-destination SSRF (type A / not SSRF)
    ('user-sync', 'mo-user-sync-main.php', 122,
     'Deep-read: the delete/test_config actions carry a (weak -1) nonce that is minted only on the manage_options admin page, so a '
     'subscriber never receives it -> effectively admin-gated. type A. FP (broken_access_control/axis_review).'),
    ('user-sync', 'Handlers/mo-user-sync-db-handler.php', 184,
     'Deep-read: the SSRF-shaped test_config request targets an ADMIN-configured destination (not attacker-controlled), and is '
     'reached only via the admin-nonce-gated handler. Admin-set destination = not SSRF. FP (ssrf/likely_true_positive_semgrep).'),
]
for slug, f, ln, reason in FPS:
    r = kb.mark_manual_fp(slug, f, ln, reason)
    print(f"[fp] {slug} {f}:{ln} -> {r}")
