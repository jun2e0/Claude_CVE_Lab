#!/usr/bin/env python3
"""Close the round-2 (2026-08-22) engine-raised candidate rows the deep-read reviewed and cleared.
Reasons transcribed from the per-plugin subagent read_summaries. Candidates that land on a
confirmed-finding line are linked as duplicates, not filed as FPs."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

# confirmed (file,line) -> confirmed id
CONFIRMED = {
    ("includes/class-evergreen_content_poster.php", 414): "9faa2b282cf225d6",
    ("inc/shortcodes.php", 3122): "2411f1bf4e24920d",
    ("wp-mailster.php", 1522): "46c024f4fe376a8e",
    ("admin/class-terms-popup-on-user-login-user-edit-page.php", 129): "05e91026159e2c8c",
}

REASON = {
 "paid-membership": ("engine1 read (FP): SQLi (options.php:3233 / shortcodes.php:6853) use in_array orderby/order whitelist + $wpdb->prepare + esc_sql; "
   "XSS shortcodes.php:1759 is a COMMENTED-OUT line; file_upload vwpm_plupload/guest are is_user_logged_in+nonce+server-side extension-whitelist gated; "
   "LFI/fopen reads $_FILES tmp_name / php://input (not attacker path); SSRF host hardcoded (google recaptcha). The real defect is the separately-confirmed "
   "negative-amount donation."),
 "modula-nextgen-migrator": ("engine1 read (FP/inconclusive): the two wp_ajax_ handlers are check_ajax_referer('modula-importer')-gated (authed, no nopriv); "
   "the nonce is minted by the absent parent modula plugin so low-priv reach is unresolved; clean_entries DELETE interpolates gallery_id but every path passes "
   "absint() (not exploitable); attachment/caption/title inputs sanitized; json_decode(base64) reads DB not POST (no POI). Not submittable as-is."),
 "upcasted-s3-offload": ("engine1 read (FP): both OPTIONS_WRITE candidates (set_s3_provider:108, save_auto_upload_setting:145) are wp_verify_nonce('wp_rest') + "
   "current_user_can('manage_options') gated; all handlers manage_options+nonce; custom_endpoint SSRF is admin-only. Only unguarded entry is "
   "dismiss_finished_cron_admin_notice (deletes two admin-notice transients) = type-A BAC, trivial impact, not submittable."),
 "terms-popup-on-user-login": ("engine1 read (FP): print_r->error_log is not an HTML sink ($debug=false); wootagger 'file upload NO-EXT-CHECK' is a Tpul_DB::insert "
   "(not an upload); download-history-csv is manage_options + check_admin_referer + is_numeric gated; DB layer uses $wpdb->insert/update + prepare + sanitize_key "
   "(no SQLi). The real defect is the separately-confirmed subscriber->admin stored XSS."),
 "evergreen-content-poster": ("engine1 read (FP): print_r/XSS content-library.php:276 is behind the EVERGREEN_CONTENT_POSTER_ENABLE_DEBUG constant (not output); "
   "SQLi content-library.php:978 is a constant query 'SELECT id,name FROM {prefix}evergreen_categories' with no interpolation and the surrounding queries use "
   "$wpdb->prepare + nonce+cap. The real defect is the separately-confirmed unauth run() dispatcher."),
 "affieasy": ("engine1 read (FP): all 15 semgrep XSS candidates are on is_admin()+current_user_can('manage_options')-gated admin views; the echoed values are "
   "integers, or sanitize_text_field($_POST) (tag-stripped), or wp_kses('post') DB values -> admin-context only, not contributor-injectable, not submittable even "
   "under mVDP. The two contributor AJAX handlers are check_ajax_referer + current_user_can('edit_posts'/'edit_post') gated; link_redirect uses absint($_GET id) to "
   "a STORED esc_url_raw'd URL (not an open redirect)."),
 "wsecure": ("engine1 read (FP): ipinfo.php:23 file_get_contents host is hardcoded https://api.ipgeolocation.io/ (the $ip is sanitize_text_field'd and appended to "
   "the query string only), the file is ABSPATH-gated (dead on direct hit) and all output is esc_html'd -> not LFI/SSRF/XSS. All settings mutation is nonce-gated "
   "(nonces minted only on manage_options pages); no low-priv->sensitive-sink path; no SQLi (prepare %i/%s/%d)."),
 "wp-mailster": ("engine1 read (FP): ~18 authed wp_ajax handlers are all wp_verify_nonce('wpmst_list_tools_action') + current_user_can('manage_options') gated; the "
   "POI axis signal is a FP (no unserialize sinks); subscribe/unsubscribe/list SQL uses $wpdb->_real_escape + intval (no injection); CSV import is nonce+admin gated; "
   "reflected $_REQUEST echoes are esc_attr(sanitize_text_field); checkserial is a premium function_exists no-op. The real defect is the separately-confirmed "
   "unauth unsubscribe IDOR (nopriv AJAX + link-based indeed2)."),
}

import json
cands = json.load(open("C:/Users/wnsgm/AppData/Local/Temp/claude/C--Users-wnsgm-Desktop-Claude-CVE-Lab/3830589f-3101-4137-8ebc-ab6566c8bf4b/scratchpad/cands2.json"))

# need candidate ids: look them up from KB by (target,file,line)
def cand_id(slug, f, l):
    for e in kb.prior_for_plugin(slug):
        if e.get("status") == "Candidate" and e.get("file") == f and int(e.get("line", -1)) == int(l):
            return e.get("id")
    return None

fp_ok = dup_ok = miss = 0
for slug, rows in cands.items():
    for f, l, rule in rows:
        key = (f, int(l))
        if key in CONFIRMED:
            cid = cand_id(slug, f, l)
            if cid:
                try:
                    kb.mark_duplicate_of(cid, CONFIRMED[key], "engine-raised row at the confirmed finding's line -- correct detection of the same defect, not a separate vuln.")
                    dup_ok += 1
                except Exception as e:
                    print(f"  dup ERR {slug} {f}:{l}: {e}"); miss += 1
            continue
        r = kb.mark_manual_fp(slug, f, int(l), REASON[slug])
        if r in ("added", "updated"):
            fp_ok += 1
        else:
            print(f"  [{r}] {slug} {f}:{l}"); miss += 1
print(f"mark_manual_fp: {fp_ok} | mark_duplicate_of: {dup_ok} | issues: {miss}")
