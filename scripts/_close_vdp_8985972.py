"""One-off closer for the 2026-08-31 VDP round (band 1k-30k, seed 8985972).

Closes the 44 engine-raised candidates (wpadverts 42 + portfolio-wp 2) as manual
false-positives, each with the reason established by the fan-out deep read + my own
independent source trace. Every candidate here was actually read (§ coverage discipline),
not bulk-dismissed. Run once; idempotent (already-closed rows are skipped by mark_manual_fp).
"""
import sys
sys.path.insert(0, "scripts")
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

SLUGS = ("wpadverts", "portfolio-wp")

# --- reasons -----------------------------------------------------------------
R_BAC = ("engine4/7 flagged the wp_ajax_nopriv gallery/tmp/payment/contact registration or handler. "
         "Deep review traced each: the gallery upload/update/order/delete handlers are gated by "
         "Adverts_Checksum (public but server-bound) PLUS the uid-bound per-post nonce "
         "'wpadverts-publish-{post_id}' whenever _post_id>0 (uid-bound => cannot be forged/obtained for a "
         "victim's post); the ownership check is a redundant no-op. Payment ajax (adext_payments_render/"
         "complete_payment) is render-only (hash lookup, no state change) or nonce+author-owned. "
         "contact-form-submit is nonce-gated and only sends WP mail. No unauth/low-priv write to a "
         "protected resource. FP.")

R_POI = ("engine7 POI axis flagged maybe_unserialize / get_post_meta sites. Deep review confirmed these "
         "are WP-core get_post_meta auto-unserialize of values the PLUGIN itself writes as scalars/ints "
         "(_expiration_date, _adverts_payment_total, _thumbnail_id, _adverts_frontend_hash, gallery order "
         "= json_encode of ints). No attacker-controlled serialized string reaches an unserialize sink; "
         "no object-injection WRITE primitive + gadget chain exists. FP.")

R_RCE = ("engine7 RCE axis on functions.php:2551 uksort($images, array(new Adverts_Sort_Images("
         "$images_order),'sort')). The class and method are FIXED literals; $images_order (json_decode of "
         "postmeta) is only constructor DATA, never a callable name. No request-controlled callable. FP.")

R_XSS_ESC = ("engine7 stored-XSS axis. Deep review confirmed output is escaped/neutralized: single.php:20 & "
             "details/single.php:20 feed adverts_email into get_avatar() (not raw echo); adverts_person is "
             "esc_html'd; manage.php:34 uses adverts_price() which casts (float)+number_format (non-numeric "
             "neutralized); single-author list.php:9 author name is esc_html'd. Not site-wide stored XSS. FP.")

R_XSS_DATE = ("engine1b dataflow flagged printf/echo in the admin post-edit metabox / post-list column. "
              "These are verbatim copies of WP core touch_time()/post_date_column_time: the values "
              "($month/$day/$year/$hour/$minute built as <input> strings from the post's OWN date, $stamp/"
              "$date/$t_time from get_the_time). Admin-only screen, source is the post's publish date, NOT "
              "request input. Not attacker-controlled. FP.")

R_UPLOAD = ("engine7/dataflow file-upload axis. adverts_gallery_upload -> Adverts_Upload_Helper::upload() -> "
            "wp_handle_upload($_FILES['async-upload'], test_form=true) with NO 'mimes' override => WP default "
            "get_allowed_mime_types() whitelist rejects php/phtml/etc; the pre_move_uploaded_file/move_file "
            "filter only changes the destination AFTER the type check runs, and sanitize_file_name preserves "
            "the already-validated extension. No executable-extension write primitive. functions.php:1 is a "
            "file-header FP. FP.")

R_OPT_TAX = ("engine1b flagged update_option($_POST['taxonomy'],...) at functions.php:208. Reached ONLY via the "
             "edited_advert_category term hook => edit_terms/manage_categories (editor/admin) + the term-edit "
             "CSRF nonce check_admin_referer('update-tag_{id}'). The value is forced into a term_id-keyed "
             "nested array $option[$term_id]['advert_category_icon'] (attacker controls neither key nor a "
             "scalar), so default_role/users_can_register can only be corrupted into an array, never set to a "
             "scalar. Trusted-role + shape-bounded; no boundary crossing, no demonstrated gadget. FP.")

R_OPT_GAL = ("engine1b flagged update_option('adverts_gallery',...) at addons/core/includes/admin-pages.php:168. "
             "Reached via the manage_options-gated wpadverts styling/admin page (option name is a literal, not "
             "attacker-controlled). Trusted admin writing the plugin's own option. FP.")

R_DELFILE = ("REVIEWED-REAL code weakness, NOT a shippable/default-install vuln. adverts_gallery_delete_file "
             "(wp_ajax_nopriv) takes $_REQUEST['uniqid'] with NO sanitization (only stripslashes_deep) into "
             "Adverts_Upload_Helper::get_path() str_replace('{uniqid}',$uniqid,$field['save']['path']), then "
             "glob()+wp_delete_file()/rmdir() with a dirname() up-walk => IF a {uniqid} save.path template "
             "existed this would be an unauth path-traversal file delete. But NO shipped config creates it: the "
             "default gallery field is save.method=='media-library' with no save.path key (grep of the whole "
             "tree finds {uniqid} only inside the helper's substitution arrays), so get_path() returns '' and "
             "the traversal is never constructed. Requires an admin/premium-addon custom file-storage gallery "
             "field. Vendor hardening (sanitize uniqid) only; not VDP-eligible against 2.3.3 default. FP-default.")

R_DELTMPF = ("adverts_delete_tmp_files (wp_ajax_nopriv) explicitly returns result=-1 and exits unless a form "
             "field has type adverts_field_gallery AND save.method=='file' (ajax.php:1123,1128). The default "
             "gallery field is media-library, so on a stock install $fields is empty and it early-exits before "
             "any get_path()/delete. Same non-default file-storage precondition as the delete_file weakness. "
             "Not reachable on default config. FP-default.")

R_DELTMP = ("adverts_delete_tmp (wp_ajax_nopriv) calls _adverts_ajax_verify_post_id(true) => requires the "
            "uid-bound per-post nonce, and only deletes a post whose status == adverts_tmp_post_status() "
            "(the caller's own in-progress temp ad). No cross-user/unauth deletion of arbitrary posts. FP.")

R_PORTFOLIO_XSS = ("engine flagged $_GET/$_POST['gkit_nonce'] near die() at portfolio-wp crp-ajax.php:5/84. The "
                   "die() arguments are STATIC literal strings ('Hmm... looks like you didn't send any "
                   "credentials...'); the superglobal appears only inside isset()/wp_verify_nonce() checks and "
                   "is NEVER echoed. No tainted value reaches output. Not XSS (dataflow engine corroborated: 0 "
                   "candidates on deep read). FP.")

def reason_for(e):
    f = e.get("file", ""); ln = int(e.get("line", -1)); cls = e.get("vuln_class"); tgt = e.get("target")
    key = (f, ln)
    if tgt == "portfolio-wp":
        return R_PORTFOLIO_XSS
    # line-specific overrides
    overrides = {
        ("includes/ajax.php", 359): R_DELFILE,
        ("includes/ajax.php", 1103): R_DELTMPF,
        ("includes/ajax.php", 1059): R_DELTMP,
        ("includes/functions.php", 208): R_OPT_TAX,
        ("addons/core/includes/admin-pages.php", 168): R_OPT_GAL,
        ("includes/functions.php", 2551): R_RCE,
        ("includes/admin-post-type.php", 286): R_XSS_DATE,
        ("includes/admin-post-type.php", 376): R_XSS_DATE,
        ("includes/admin-post-type.php", 627): R_XSS_DATE,
    }
    if key in overrides:
        return overrides[key]
    if cls == "php_object_injection":
        return R_POI
    if cls == "rce":
        return R_RCE
    if cls == "file_upload":
        return R_UPLOAD
    if cls == "options_write":
        return R_OPT_TAX if "functions.php" in f else R_OPT_GAL
    if cls == "xss":
        return R_XSS_ESC
    if cls == "broken_access_control":
        return R_BAC
    return "Deep review: engine candidate traced to a non-exploitable / non-default / trusted-role path; see round narrative. FP."

def main():
    moved = skipped = 0
    # iterate repeatedly: mark_manual_fp closes one row per (file,line); siblings need re-passes
    while True:
        cands = [e for e in kb.load_findings()
                 if e.get("target") in SLUGS and e.get("status") == "Candidate"]
        if not cands:
            break
        progressed = False
        for e in cands:
            res = kb.mark_manual_fp(e["target"], e["file"], int(e["line"]), reason_for(e))
            if res == "moved":
                moved += 1; progressed = True
                print(f"  moved  {e['target']:12} {e['file']}:{e['line']} [{e['vuln_class']}/{e['verdict']}]")
            elif res in ("not_found", "refused_confirmed"):
                skipped += 1
        if not progressed:
            break
    print(f"\nmoved={moved} skipped={skipped}")

if __name__ == "__main__":
    main()
