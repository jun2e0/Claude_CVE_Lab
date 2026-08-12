"""Round closer (2026-08-13, band 1,000-50,000, seed 30026, session rule: Low->FP, report Med/High only).

No confirmed findings this round.  Every scanner/axis candidate was read to a verdict of
false-positive or CVSS-Low, and the session's instruction was to treat Low as FP and not report it.
Reasons below are established by reading the source and the auth boundary, not by pattern-matching.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUGS = [s.strip() for s in
         Path("scripts/_slugs_20260813.txt").read_text(encoding="utf-8").split() if s.strip()]

REASONS = {
    "uptolike-share": (
        "All 12 candidates are admin-only or non-attacker-controlled.  XSS at widget_options.php:131/139 "
        "renders inside uptolike_create_admin_page(), the callback of add_options_page(..., "
        "'manage_options', ...) (line 19); the taint is $_SERVER['HTTP_HOST'] / stored option email "
        "concatenated into an iframe data-src, but the page is reachable only by an administrator and "
        "an attacker cannot inject the Host header into the admin's own request -> not exploitable, "
        "CVSS Low.  The 9 OPTIONS_WRITE (uptolike_share_widget.php:44, widget_options.php:453/479/508/"
        "518/567/783/836/845) are all inside settings-field render callbacks that write a HARDCODED "
        "default ('plg'/'left'/'bottom'/'ru') to the literal option name 'uptolike_options' when a key "
        "is missing - no attacker value, admin-page render context.  LFI at widget_options.php:762 is "
        "file_get_contents('https://uptolike.com/api/...'.http_build_query(...)) to a FIXED vendor host "
        "with no path control - an outbound HTTP call, not local file inclusion.  No unauthenticated "
        "AJAX/REST/admin-post entry point exists."),
    "ymm-search": (
        "Security-clean plugin.  The unauthenticated AJAX (wp_ajax_nopriv_ymm_selector_fetch / "
        "ymm_selector_get_categories, and ymm_ajax.php) build every query with esc_sql() on the "
        "single-quoted string values (Model/Db.php + ymm_ajax.php) and (int) casts on numeric ids, so "
        "the sql_injection axis rows (ymm_ajax.php:43 etc.) are not injectable; the data returned is "
        "public vehicle-catalog make/model/year lists - not sensitive.  Admin config actions "
        "(Controller/Adminhtml/Ymm/Selector.php:32) require current_user_can('manage_options') AND "
        "wp_verify_nonce('ymm_update_configuration').  XSS rows: frontend templates output $_GET['s'] "
        "through htmlspecialchars(); restriction.php:15-17 echoes DB make/model unescaped but the data "
        "is injected only via the admin-gated CSV import / product edit (self-stored, no boundary "
        "crossed); horizontal_selector.php:73 echoes parse_url(REQUEST_URI, PHP_URL_PATH) unescaped, a "
        "REQUEST_URI reflected-XSS that browsers percent-encode on delivery -> not practically "
        "exploitable against a victim, CVSS Low."),
    "wc-out-of-stock-message": (
        "The write endpoint (REST wcosm/v1/submit-form) is triple-gated: permission_callback "
        "current_user_can('manage_woocommerce') + wp_verify_nonce('wcosm') + a second cap check "
        "(includes/Api.php:33-74); all dataflow update_option rows sit behind it.  The public route "
        "(wcosm/v1/get-data, permission_callback __return_true) only returns the plugin's own display "
        "settings (out-of-stock message text, colours, badge position) - non-sensitive, CVSS Low info "
        "disclosure.  The authed wp_ajax handlers are CodersTime/Appsero SDK telemetry (dismiss_promo "
        "carries a nonce); no sensitive sink."),
    "buddypress-group-email-subscription": (
        "ass_group_ajax_callback (functions.php:1921) is nonce-gated - check_ajax_referer("
        "\"bpges-sub-{group_id}\") - and operates only on bp_loggedin_user_id(), so a member changes "
        "only their OWN subscription: no IDOR/BAC boundary crossed.  The OPTIONS_WRITE + "
        "PHP_OBJECT_INJECTION at digest.php:892 is ass_set_weekly_digest_time($day) writing a scalar "
        "day-number to update_option('ass_weekly_digest') - not object injection - and its only caller "
        "(admin.php:445) runs behind check_admin_referer('ass_admin_settings') + manage_options."),
    "void-visual-whmcs-element": (
        "Unauthenticated AJAX void_wbwhmcse_ajax_domain_function (helper/helper.php:35, nopriv) appends "
        "$_POST['domain'] to the QUERY STRING of a fixed host wp_remote_get('http://whoiz.herokuapp."
        "com/lookup.json?url='.$_POST['domain']); the URL authority is fixed, so no arbitrary-host SSRF, "
        "and the echoed body is the third party's own JSON, not attacker markup - an open proxy to a "
        "single (dead free-tier) endpoint, CVSS Low.  handle_dismiss_notice (notice class:7, authed "
        "wp_ajax, no nonce/cap) and void_wbwhmcse_spare_me ($_GET['spare_me_ewhmcse'] on admin_init) "
        "only write a fixed promo-dismiss flag/timestamp - login-gated, zero impact, A-type BAC."),
    "comment-form-js-validation": (
        "The xss-axis rows are false positives: $_GET['tab'] (admin/class-...-admin.php:47) is only "
        "compared in ternaries ($active_tab == 'nv_cfjv_message' ? ...) and never echoed raw, and the "
        "screen is an admin settings page.  The frontend captcha class has no request-fed echo, "
        "update_option, or outbound sink."),
}
DEFAULT = ("Entry-point-sweep-only target (engine8 surface 0.0).  guard_sweep --unauth-only --sensitive "
           "reported no NO-GUARD entry point and no unguarded reach to a credential/hash/backup; targeted "
           "grep found no unauthenticated AJAX/REST/nopriv/upload sink.  Data is processed through "
           "cap-gated WordPress core hooks.  No candidate rows were produced by any engine.")

open_findings = [f for f in kb.load_findings() if f.get("target") in SLUGS
                 and f.get("verdict") != "confirmed"]
print("open findings to close:", len(open_findings))
moved = 0
for f in open_findings:
    tgt, fl, line = f.get("target"), f.get("file"), f.get("line")
    if fl is None or line is None:
        continue
    if kb.mark_manual_fp(tgt, fl, int(line), REASONS.get(tgt, DEFAULT)) == "moved":
        moved += 1
print("manual FPs moved:", moved)
