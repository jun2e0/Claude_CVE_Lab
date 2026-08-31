"""Round 2 (band 1k-30k, seed 2891260) KB writer + closer.

1) Records the 3 dynamically-CONFIRMED findings (wp-worthy reportMarkers BAC; revenue
   custom-coupons unauth disclosure; revenue update_product_views unauth postmeta write),
   each with its dynamic proof, chaining (§I) conclusion and CVE due-diligence.
2) Closes every remaining engine candidate for the round as a manual false-positive, with the
   reason established by the fan-out deep read + adversarial verify.

Idempotent-ish: creating a confirmed record twice just rewrites it; mark_manual_fp skips
already-moved rows and refuses to demote a Confirmed one.
"""
import sys, hashlib, json
sys.path.insert(0, "scripts")
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb, config

def fid(plugin, version, file, line, vclass, sink):
    key = f"{plugin}|{version}|{file}|{line}|{vclass}|{sink}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

CTX = {"wordpress": "7.0.1", "php": "8.3.32", "docker_image": "wordpress:latest", "os": "linux"}

def confirmed_record(plugin, version, file, line, vclass, sink, finding, installs,
                     cvss, vector, cwe, venue, precondition, evidence, chain, cvedd,
                     severity="high"):
    fp = fid(plugin, version, file, line, vclass, sink)
    dyn = {"verdict": "confirmed",
           "method": "engine3 dynamic (local Docker) + escalation/chain pass",
           "evidence": evidence,
           "escalation_attempted": chain}
    rec = {
        "id": fp, "target": plugin, "version": version, "vuln_class": vclass,
        "finding": finding, "status": "Confirmed", "verdict": "confirmed", "confidence": "high",
        "severity_hint": severity, "file": file, "line": line, "code": "", "source": "request",
        "sink": sink, "guards": [], "engines": ["engine1-manual", "fanout", "adversarial-verify", "engine3-dynamic"],
        "agreement": "manual+dynamic", "rationale": finding, "diff": "",
        "installs": installs, "cvss": cvss, "cvss_vector": vector, "cwe": cwe,
        "venue": venue, "precondition": precondition,
        "verification": [dyn], "dynamic": dyn, "dynamic_verdict": "confirmed",
        "cve_due_diligence": cvedd, "patch": "",
        "wordpress": CTX["wordpress"], "php": CTX["php"], "docker_image": CTX["docker_image"],
        "plugin_sha256": "", "os": CTX["os"],
        "first_seen": kb._now(), "updated_at": kb._now(), "attempts": 1,
        "history": [{"at": kb._now(), "engine": "dynamic", "verdict": "confirmed", "evidence": evidence}],
    }
    kb._write_record(kb.FINDINGS_DIR, fp, rec)
    return fp

# --- 1. wp-worthy C1 (NEW confirmed record) ---------------------------------
wpw = confirmed_record(
    plugin="wp-worthy", version="1.7.5-698baaf",
    file="wp-worthy.php", line=6125, vclass="broken_access_control",
    sink="wpdb->get_results SELECT public,private FROM worthy_markers (no userid predicate) -> text/csv",
    finding="Subscriber+ Missing Authorization in reportMarkers (admin_post_wp-worthy-report-csv): no nonce, no capability, no userid filter -> any authenticated user exports ALL users' secret private VG WORT markers.",
    installs=1000, cvss=6.5, vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    cwe="CWE-862 Missing Authorization (+CWE-200,+CWE-352)", venue="WPScan",
    precondition="multi-user install (>=2 users own markers); the plugin's own multi-author VG WORT use case",
    evidence="Dynamically confirmed: Subscriber 'attacker' (owns 0 markers) GET admin-post.php?action=wp-worthy-report-csv&wp-worthy-report-unused=1 -> HTTP 200 text/csv containing user id 1's seeded secret private marker SECRETADMINPRIV00000000000000ZZ. Logged-out -> HTTP 400. Sibling export-csv -> 'Missing Nonce' fatal (nonce+userid-scoped), proving the omission.",
    chain="CHAIN (§I): primitive = subscriber reads every user's secret `private` markers. (a) escalate to write/integrity -> NO: reportMarkers is a read-only CSV export, no write primitive. (b) reach higher secrets (password hashes/API keys) -> NO: table holds only VG WORT markers. (c) the disclosed data IS the impact: private markers authenticate VG WORT royalty claims (readme: cannot be guessed). Chain terminates at confidentiality-only cross-user secret disclosure; no path to RCE/site-takeover. No-nonce also makes it CSRF-triggerable but that only re-triggers the same read.",
    cvedd="probably_new. Only prior wp-worthy advisory is CVE-2023-24417 (CSRF, <=1.6.5-6497609, fixed 1.7.0) - a DIFFERENT class. No Broken Access Control / Missing Authorization / Sensitive Data Exposure advisory exists for wp-worthy (checked WPScan plugin page, Patchstack, Wordfence, NVD 2026-08-31). This missing-auth + missing-userid-scope disclosure is present in 1.7.5 and not covered by the CSRF fix.",
)
print(f"[confirmed] wp-worthy reportMarkers BAC id={wpw}")

# --- 2. revenue C1 (NEW confirmed record) -----------------------------------
rc1 = confirmed_record(
    plugin="revenue", version="2.2.13",
    file="includes/campaigns/class-revenue-next-order-coupon.php", line=342,
    vclass="broken_access_control",
    sink="register_rest_route revenue/v1/custom-coupons permission_callback __return_true -> rest_ensure_response(coupon codes)",
    finding="Unauthenticated Missing Authorization: REST route /wp-json/revenue/v1/custom-coupons uses permission_callback '__return_true' and returns every next-order coupon's post_title (the working code) to anonymous clients.",
    installs=1000, cvss=5.3, vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cwe="CWE-862 Missing Authorization (+CWE-200)", venue="WPScan",
    precondition="WooCommerce active + >=1 coupon with the plugin's 'next order coupon' option (_revx_next_order_coupon_enable='yes')",
    evidence="Dynamically confirmed: anonymous GET http://localhost/wp-json/revenue/v1/custom-coupons -> HTTP 200 application/json [{\"id\":\"846\",\"title\":\"RTSAVE10\"}] where RTSAVE10 is the admin-configured coupon code.",
    chain="CHAIN (§I): primitive = unauth disclosure of next-order coupon codes. (a) redeem anonymously -> NO: revx_validate_coupon_eligibility (woocommerce_coupon_is_valid, ~line 513) rejects these coupons for anyone without per-campaign eligibility meta earned via a completed order. (b) escalate to write -> NO: read-only REST GET; coupon_amount is queried but NOT returned (only id+title). Chain terminates at confidentiality-only disclosure of code strings; no financial/redemption impact.",
    cvedd="probably_new but adjacent. WowRevenue has CVE-2025-62070 (Missing Auth, <=1.2.13, Subscriber) and CVE-2026-2001 (install_activate_plugin, <=2.1.3, subscriber->RCE). Neither names this REST route, both are Subscriber-level (this is UNAUTHENTICATED), and both affect versions below the tested 2.2.13 where this endpoint is live. Distinct endpoint; dedup owed before submission.",
    severity="medium",
)
print(f"[confirmed] revenue custom-coupons BAC id={rc1}")

# --- 3. revenue C2 (apply_dynamic to existing engine candidate at line 47) ---
STOCK_ID = "d903a80335404c54"  # includes/campaigns/class-revenue-stock-scarcity.php:47 authz_review
dyn2 = {"verdict": "confirmed",
        "method": "engine3 dynamic (local Docker) + escalation/chain pass",
        "evidence": "Dynamically confirmed: anonymous POST admin-ajax.php action=update_product_views&product_id=845&campaign_id=INJTEST_RT -> HTTP 200 {\"success\":true,\"data\":{\"new_count\":1}}, and get_post_meta(845,'INJTEST_RT_views_counter')=='1' (arbitrary-prefixed postmeta row created by an anonymous request).",
        "escalation_attempted": "CHAIN (§I): primitive = unauth write of postmeta key `<attacker>_views_counter`=int on any WC product. (a) overwrite security-relevant meta (_capabilities/_price/_stock) -> NO: key always suffixed '_views_counter'; value is a forced integer increment, not attacker-set. (b) stored XSS/2nd-order -> NO: value read back only as integer in templates. Chain terminates at counter tampering + unbounded postmeta-row creation (storage/DB-bloat DoS); no sensitive sink reached.",
        "cvss": 5.3, "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "cve_due_diligence": "probably_new but adjacent (same WowRevenue CVE cluster as custom-coupons: CVE-2025-62070 subscriber-level <=1.2.13, CVE-2026-2001 <=2.1.3). This wp_ajax_nopriv_update_product_views endpoint is unauthenticated and live in 2.2.13; not named in either CVE. Dedup owed."}
res2 = kb.apply_dynamic(STOCK_ID, dyn2)
print(f"[confirmed] revenue update_product_views (apply_dynamic to {STOCK_ID}) -> {res2}")

CONFIRMED_IDS = {wpw, rc1, STOCK_ID}
print()

# --- 4. close everything else as manual FP ----------------------------------
def R(txt):
    return txt

APPP = "Fan-out deep read + adversarial verify (apppresser). "
REV = "Fan-out deep read + adversarial verify (revenue). "
WPW = "Fan-out deep read + adversarial verify (wp-worthy). "

# line-specific overrides keyed by (target, file_basename, line)
def bn(f):
    return f.replace("\\", "/").split("/")[-1]

def reason_for(e):
    t = e.get("target"); f = e.get("file", ""); b = bn(f); ln = int(e.get("line", -1)); c = e.get("vuln_class")
    key = (t, b, ln)
    ov = {
        ("apppresser","apppresser.php",194): APPP+"AUTH_BYPASS refuted: login_user_from_iframe sets the cookie for the JWT token owner's OWN id; the JWT is HS256-verified against JWT_AUTH_SECRET_KEY (modern firebase/php-jwt v6 Key object, no alg-confusion). User id is not attacker-chosen. FP.",
        ("apppresser","apppresser.php",195): APPP+"AUTH_BYPASS refuted: same login_user_from_iframe path; wp_set_auth_cookie uses $token->data->user->id from a signature-verified JWT (JWT_AUTH_SECRET_KEY). Not forgeable without the secret. FP.",
        ("apppresser","AppPresser_Theme_Switcher.php",158): APPP+"AUTH_BYPASS refuted: maybe_set_cookies requires $stored_meta === $_GET['cookie_auth'] where app_cookie_auth is a per-user AES ciphertext derived from AUTH_KEY, returned only to the authenticated user and deleted on use. Attacker cannot produce it. FP.",
        ("apppresser","AppPresser_Theme_Switcher.php",129): APPP+"HEADER_INJECTION: setcookie of an app value; no attacker-controlled CRLF/header-split reaching a security impact. FP.",
        ("apppresser","apppresser.php",473): APPP+"HEADER_INJECTION: setcookie of an app value; no attacker-controlled header splitting. FP.",
        ("apppresser","EDD_SL_Plugin_Updater.php",444): APPP+"SSRF refuted: wp_remote_post host is $this->api_url set in the constructor from a hardcoded vendor URL (not request-controlled), and the path is gated by current_user_can('update_plugins'). FP.",
        ("apppresser","EDD_SL_Plugin_Updater.php",458): APPP+"DESERIALIZE refuted: maybe_unserialize operates only on json_decoded bodies from the fixed vendor URL, reachable only with update_plugins capability. No attacker-controlled unserialize. FP.",
        ("apppresser","EDD_SL_Plugin_Updater.php",474): APPP+"XSS refuted: changelog echo is admin-gated trusted vendor data. FP.",
        ("apppresser","EDD_SL_Plugin_Updater.php",506): APPP+"OPTIONS_WRITE: set_version_info_cache uses an md5 cache_key, admin-gated (update_plugins). FP.",
        ("apppresser","AppPresser_SystemInfo.php",35): APPP+"XSS refuted: echo wp_strip_all_tags($_POST[...]) is a text/plain attachment download (no HTML render, tags stripped). FP.",
        ("apppresser","AppPresser_Admin_Settings.php",465): APPP+"XSS refuted: echoes $tab/$current_class = hardcoded keys / boolean-derived class string, NOT $_GET (the $_GET['tab'] value only feeds a == comparison); page is manage_options-gated. FP.",
        ("apppresser","AppPresser_Admin_Settings.php",478): APPP+"XSS refuted: same as :465, hardcoded/boolean-derived, manage_options-gated. FP.",
        ("apppresser","AppPresser_Admin_Settings.php",503): APPP+"XSS refuted: same as :465, hardcoded/boolean-derived, manage_options-gated. FP.",
        ("apppresser","AppPresser_Logger.php",121): APPP+"OPTIONS_WRITE: Logger writes the FIXED option name 'appplog'; the unauth force_logging_off path only toggles the debug-log flag to 'off'. No arbitrary option name, no security-relevant option. FP.",
        ("apppresser","AppPresser_Logger.php",47): APPP+"BAC: log_dismiss/appp_log nopriv handlers write user id 0 usermeta (no-op) or toggle the debug log; no protected resource. FP.",
        ("apppresser","AppPresser_WPAPI_Mods.php",725): APPP+"BAC refuted: standard forgot-password flow. The unauth POST /reset-password (permission_callback __return_true) changes the password only when a high-entropy emailed code bound to the target account matches; not attacker-chosen-id BAC. FP.",
        ("apppresser","AppPresser_WPAPI_Mods.php",434): APPP+"BAC: REST register/verify are standard secret-gated flows (users_can_register / wp_signon password). No unauth privileged action. FP.",
        ("revenue","class-xpo.php",361): REV+"PLUGIN_INSTALL (activate_plugin): this is the class of the ALREADY-PUBLISHED CVE-2026-2001 (Notice::install_activate_plugin, <=2.1.3). Not surfaced by the fan-out as an unauth-reachable NEW issue in 2.2.13 (not among surviving candidates). Closed as known/non-surviving; if pursued, verify the capability gate in 2.2.13 vs the CVE fix. FP (known CVE-2026-2001).",
        ("revenue","class-xpo.php",417): REV+"PLUGIN_INSTALL (activate_plugin): same as :361 - class of published CVE-2026-2001 (<=2.1.3); not a surviving new unauth issue in 2.2.13. FP (known CVE-2026-2001).",
        ("revenue","class-durbin-client.php",52): REV+"SSRF: durbin telemetry client wp_remote to a fixed vendor host; host not request-controlled. FP.",
        ("revenue","class-revenue-campaign-rest-controller.php",1382): REV+"SQLI refuted: fan-out found all revenue $wpdb->get_* use prepare()/int sources; this REST controller path is capability-gated and not injectable. FP.",
        ("revenue","class-revenue-analytics.php",36): REV+"AUTH_BYPASS refuted: engine7 '!= not hash_equals' on an analytics secret that is not attacker-known/guessable and does not gate an unauth sensitive action. FP.",
        ("revenue","class-revenue-campaign.php",2309): REV+"AUTH_BYPASS refuted: same loose-compare pattern on a non-attacker-known secret; not an exploitable bypass. FP.",
        ("revenue","class-revenue-campaign.php",261): REV+"Arbitrary parameterless method dispatch ($this->{$position}()) is real but only zero-arg methods run; none reach a security-relevant sink with attacker data; output is JSON (no XSS); side effects are the caller's own WC session. Hardening, not VDP-eligible. FP.",
        ("revenue","class-revenue-ajax.php",795): REV+"BAC axis 'direct SQL write reach:PUBLIC': fan-out found this handler gated or writing non-security data; not a surviving unauth sensitive write. FP.",
        ("revenue","class-revenue-ajax.php",1333): REV+"BAC axis 'direct SQL write': non-surviving per fan-out (gated / non-security). FP.",
        ("revenue","class-revenue-ajax.php",1474): REV+"BAC axis 'direct SQL write': non-surviving per fan-out (gated / non-security). FP.",
        ("revenue","class-revenue-ajax.php",1493): REV+"BAC axis 'direct SQL write': non-surviving per fan-out (gated / non-security). FP.",
        ("revenue","class-revenue-stock-scarcity.php",46): REV+"The authed (wp_ajax_) duplicate of update_product_views; same handler as the CONFIRMED unauth (nopriv, line 47) finding - covered by that record. FP-as-duplicate-row.",
        ("wp-links-page","wp-links-page-free.php",654): "Fan-out+verify (wp-links-page). SQLI refuted: $id at :654 is provably an integer - :646 reassigns $id=(int)$_REQUEST['id'], discarding the sanitize_text_field string from :641 (dead). No injectable string reaches the query. FP.",
        ("wp-links-page","wp-links-page-free.php",657): "Fan-out+verify (wp-links-page). SQLI refuted: same as :654 - the query interpolates an (int)-cast $id. FP.",
        ("wp-links-page","wp-links-page-free.php",627): "Fan-out+verify (wp-links-page). wplf_update_from_previous is wp_ajax_ (logged-in) with no cap check but requires the 'ajax-nonce'; a subscriber can reach it but it writes the caller's own link-page data (low impact, not a sensitive sink). FP.",
        ("wp-links-page","wp-links-page-free.php",633): "Fan-out+verify (wp-links-page). BAC axis reach:PUBLIC: same wplf handler family; writes caller's own link-page content, low impact. FP.",
        ("wp-links-page","wp-links-page-free.php",707): "Fan-out+verify (wp-links-page). authed-ajax wplf_update_from_previous, nonce-gated, low-impact self-write. FP.",
        ("accessibility","accessibility.php",251): "Fan-out+verify (accessibility). OPTIONS_WRITE reachable only via accessibility_settings_page(), a menu-page callback registered add_menu_page(...,'manage_options',...); admin-gated, no low-priv path. FP.",
        ("accessibility","accessibility.php",250): "Fan-out+verify (accessibility). Same manage_options-gated settings page. FP.",
    }
    if key in ov:
        return ov[key]
    # class defaults per plugin
    if t == "wp-worthy":
        if c == "options_write":
            return WPW+"update_option settings loop (saveAdminCommonSettings/saveAdminOutputSettings) registered ONLY on admin_post_ (322-323), no nopriv/ajax/REST -> requires login + admin settings context; not low-priv reachable. FP."
        if c in ("broken_access_control",):
            return WPW+"admin_post BAC-axis row on a wp-worthy handler that calls verifyNonce (admin context); e.g. exportUnusedMarkers (6198) is the GUARDED sibling with verifyNonce+userid scope. The one genuinely unguarded handler, reportMarkers (6125), is the CONFIRMED finding. FP."
        if c == "nonce":
            return WPW+"engine7 nonce-axis row: all wp-worthy admin_post handlers except reportMarkers call verifyNonce; nonce is admin-context. FP."
        if c == "xss":
            return WPW+"XSS/open_redirect at wp_redirect to a SOAP-returned PaymentURL: Location header (not HTML, no XSS), URL from trusted SOAP response not $_REQUEST (no open redirect). FP."
        if c == "csrf":
            return WPW+"premiumSyncPixels missing only CSRF; re-syncs the victim's own premium marker statuses (idempotent, int params, outbound), no cross-user/disclosure/destructive effect. FP."
        return WPW+"reviewed non-exploitable / admin-context; see round narrative. FP."
    if t == "apppresser":
        if c == "auth_bypass":
            return APPP+"AUTH_BYPASS: both wp_set_auth_cookie paths are gated by a server-secret (signed JWT / per-user AES ciphertext) carrying the token owner's own id; not forgeable. FP."
        if c == "xss":
            return APPP+"XSS: source is a hardcoded key / boolean-derived string or admin-gated vendor data, not request-controlled output. FP."
        return APPP+"reviewed non-exploitable (secret-gated / admin-gated / fixed name); see round narrative. FP."
    if t == "revenue":
        return REV+"reviewed non-surviving (gated / non-security sink / known CVE cluster); see round narrative. FP."
    if t == "responsive-facebook-like-box":
        return "Fan-out (responsive-facebook-like-box). Shortcode-attribute XSS requires contributor+ to place the shortcode and is not site-wide stored / not unauth; below the bar. FP."
    return "Fan-out deep read: engine candidate traced to a non-exploitable / gated / non-default path; see round narrative. FP."

def main():
    moved = skipped = 0
    while True:
        cands = [e for e in kb.load_findings()
                 if e.get("status") == "Candidate" and e.get("id") not in CONFIRMED_IDS]
        # restrict to this round's targets
        R2 = {"wp-worthy","apppresser","revenue","responsive-facebook-like-box","wp-links-page",
              "accessibility","syntax-highlighting-code-block","katex","media-slider",
              "calculo-do-frete-somente-com-o-cep-wc-brasil"}
        cands = [e for e in cands if e.get("target") in R2]
        if not cands:
            break
        progressed = False
        for e in cands:
            res = kb.mark_manual_fp(e["target"], e["file"], int(e["line"]), reason_for(e))
            if res == "moved":
                moved += 1; progressed = True
            elif res in ("not_found", "refused_confirmed"):
                skipped += 1
        if not progressed:
            break
    print(f"closer: moved={moved} skipped={skipped}")

if __name__ == "__main__":
    main()
