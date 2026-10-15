"""Close Wordfence round 20261016_075946 (band 10k-1M, seed 4716978, wordfence
mode, standard tier, FULL 10-agent fan-out). 10 targets, 0 CONFIRMED.

Every target came back clean for the in-scope Wordfence classes (Critical unauth
>=25 / High Subscriber-Customer >=500, plus the lower-severity in-scope classes
for the four >=50k targets). The 306 scanner candidates (engines 0/1b/2/4/7/8)
are closed below with per-row reasons taken from the fan-out source review
(each agent independently re-derived the entry surface with `grep -rn`).

No CONFIRMED finding ⇒ no engine3 dynamic, no chaining, no CVE due-diligence,
no PoC, no submission. The one prior Confirmed record the gate counts for these
slugs is pre-cutover and already dispositioned (not from this round).

Honest residuals recorded in the round report (NOT Wordfence-eligible, not
submitted): drag-and-drop `.phtm`/`.php6` wildcard-mode ext gap (needs
non-default plugin config AND non-standard Apache handler); open-user-map raw
custom-field attribute-injection (premium-only shortcode, not in the free
package); slim-seo Log404 ORDER BY (manage_options-gated) and Notification
dismiss (no-CIA); quiz-master-next load_question_data interpolation (caller
passes a DB-origin int).
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

# ---- per (slug, class) disposition reasons, grounded in the fan-out reports ----
R = {
 ("betterlinks","broken_access_control"):
   "Ajax.php:103 nopriv click-tracking only does a prepared click-row INSERT (public analytics by "
   "design); no option/meta/user/post write. Not-a-vuln (fan-out verified).",
 ("betterlinks","header_injection"):
   "Static/literal header values; no request-derived concatenation into a header() sink.",
 ("betterlinks","options_write"):
   "update_option paths (Ajax.php 376/1273/1276) are current_user_can('manage_options')+nonce; the "
   "Mcp_OAuth add_option uses a hash-derived name and is reached only for a valid pre-issued OAuth "
   "code (PKCE-S256 + hash_equals), never an arbitrary low-priv write. Admin-only.",

 ("drag-and-drop-multiple-file-upload-contact-form-7","broken_access_control"):
   "Upload/delete are public-by-design CF7 form handlers; the 'nonce' is a public token. The delete "
   "handler is bound to a per-folder ownership transient (hash_equals) so a caller can only touch "
   "folders it created — no cross-user access. Fan-out verified.",
 ("drag-and-drop-multiple-file-upload-contact-form-7","file_delete"):
   "wp_delete_file gated by per-folder ownership token (hash_equals) + unique_id==dirname check + "
   "\\.\\.[/\\\\] traversal block + sanitize_file_name basename + realpath containment under "
   "wpcf7_dnd_dir. No deletion outside the caller's own folder.",
 ("drag-and-drop-multiple-file-upload-contact-form-7","file_upload"):
   "Server-side extension WHITELIST (preg_match allowed-list + dnd_cf7_validate_type) + "
   "wpcf7_antiscript_file_name() rewriting php/phtml/pl/py/… to .txt + .htaccess deny-exec on the "
   "upload dir. 'PHP in a safe .jpg' is an explicit Wordfence FP. Residual .phtm/.php6 survive only "
   "in wildcard filetypes:* mode AND on a non-standard Apache handler mapping = not a reliable unauth "
   "Critical (recorded in round report, not submitted).",
 ("drag-and-drop-multiple-file-upload-contact-form-7","header_injection"):
   "Mislabel: it is strpos($_SERVER['HTTP_USER_AGENT'],'curl'), a UA string compare, not a header() sink.",
 ("drag-and-drop-multiple-file-upload-contact-form-7","lfi"):
   "dnd_logs() has zero callers (grep: definition only) and its path is server-derived — dead code.",
 ("drag-and-drop-multiple-file-upload-contact-form-7","path_traversal"):
   "Delete-path traversal blocked by realpath containment + \\.\\. block + sanitize_file_name basename; "
   "unique_id restricted to [a-zA-Z0-9_-]. No escape from the upload dir.",
 ("drag-and-drop-multiple-file-upload-contact-form-7","xss"):
   "print_r echo @208 is in dnd_cf7_get_unique_id which is on no hook and has zero callers (dead); "
   "uploaded filename is sanitize_file_name'd (strips < > \" ' &) and all ajax output is wp_send_json "
   "(JSON, no reflected HTML). No low-priv rendered sink.",

 ("essential-addons-for-elementor-lite","auth_bypass"):
   "eael_otp_finalize_login sets the session user_id only AFTER wp_authenticate($user,$password) "
   "succeeds; token=wp_generate_password(32), code hashed + hash_equals + 5-attempt lockout. Genuine "
   "2nd factor, not an auth bypass (the password was verified). Fan-out verified.",
 ("essential-addons-for-elementor-lite","broken_access_control"):
   "Handlers relying only on the shared public eael_get_token nonce reach no sensitive sink: cart-qty "
   "touches the caller's own session; compare/quickview return public product data behind "
   "visibility/status/password checks. No low-priv write to option/meta/user.",
 ("essential-addons-for-elementor-lite","options_write"):
   "typeform_auth_handle now refuses AJAX and requires manage_options, writing one fixed option. Admin-only.",
 ("essential-addons-for-elementor-lite","php_object_injection"):
   "The only non-literal maybe_unserialize is Theme_Builder/Models/Template.php:227 (the site's own "
   "post-meta during admin template duplication — no attacker-controlled serialized input, no gadget). "
   "The other hits are the axis engine mislabelling update_option/set_transient writers as unserialize "
   "stores. No unserialize() of request data and no POP gadget in plugin or vendor/ ⇒ POI-no-gadget, OOS.",
 ("essential-addons-for-elementor-lite","rce"):
   "Axis mislabel: the callable is a fixed internal method / closure, not attacker-controlled.",
 ("essential-addons-for-elementor-lite","ssrf"):
   "SSRF is always out of scope in Wordfence mode (WPScan-only) — not hunted.",
 ("essential-addons-for-elementor-lite","xss"):
   "Ajax_Handler 366/1380 echo template-rendered post/product HTML (realpath-pinned include; settings "
   "are admin-saved), no raw request reflection; the Login_Register echoes are esc_attr()-wrapped.",

 ("gallery-slider-for-woocommerce","rce"):
   "metabox-options call_user_func dispatches a developer-registered field-config callback checked with "
   "is_callable(); only the argument $field_value is attacker-controlled (sanitizer-dispatch, not RCE). "
   "Also gated by nonce + current_user_can('edit_post') = admin, above the subscriber/customer ceiling.",

 ("open-user-map","broken_access_control"):
   "Edit/delete gated by current_user_can('edit_oum-locations') + author/edit_post (subscribers lack "
   "the cap); CSV import/export + update-notice dismissal are manage_options; getting_started dismiss "
   "only flips a cosmetic admin-notice flag (no CIA); vote inc/dec is business-logic/no-CIA (PRO-gated). "
   "Front-end submissions default to post_status='pending' (admin approval before publication).",
 ("open-user-map","file_upload"):
   "Image upload is an extension WHITELIST (jpg/jpeg/png/webp) + is_uploaded_file + filename forced to "
   "uniqid().ext in uploads/oum-useruploads/; audio whitelist mp3/wav/mp4/m4a with {post_id}.ext. No "
   "PHP extension and no traversal.",
 # open-user-map XSS handled by file-pattern function below

 ("print-invoices-packing-slip-labels-for-woocommerce","broken_access_control"):
   "All sensitive handlers gate on check_write_access() -> logged-in + nonce + check_role_access() "
   "(manage_options/manage_woocommerce = admin/shop-manager, above ceiling); the only guest entry "
   "(print_window) verifies hash_equals($order->get_order_key(), $access_key) and the logged-in path "
   "enforces order ownership (get_user_id vs get_current_user_id). Banner-dismiss handlers are no-CIA.",
 ("print-invoices-packing-slip-labels-for-woocommerce","file_delete"):
   "Reachable only via check_write_access/ajax_main = admin-only.",
 ("print-invoices-packing-slip-labels-for-woocommerce","lfi"):
   "file_get_contents @4427 operates on $_FILES[...]['tmp_name'] (a PHP upload temp path) behind nonce "
   "+ check_role_access() (admin). Not attacker-controlled path, above ceiling.",
 ("print-invoices-packing-slip-labels-for-woocommerce","options_write"):
   "Admin-gated settings handler (check_write_access = manage_options/manage_woocommerce) + nonce.",
 ("print-invoices-packing-slip-labels-for-woocommerce","php_object_injection"):
   "maybe_unserialize of plugin-internal options (installation_date, site_token, version) with no "
   "attacker write path and no gadget chain. POI-no-gadget is OOS.",
 ("print-invoices-packing-slip-labels-for-woocommerce","ssrf"):
   "SSRF is out of scope in Wordfence mode even at >=50k (WPScan-only) — not hunted.",
 ("print-invoices-packing-slip-labels-for-woocommerce","xss"):
   "The axis-XSS option keys are written only by admin-gated settings handlers (admin-sourced, not "
   "low-priv injection); customer order fields are escaped at source (customer note/phone/ssn -> "
   "wp_kses_post, billing/shipping -> WC get_formatted_address esc_html). No low-priv persisted payload.",
 ("print-invoices-packing-slip-labels-for-woocommerce","xxe"):
   "DOMDocument load lives in the admin-only customizer (check_write_access = manage_options) and modern "
   "libxml disables external-entity loading by default; not reachable below admin.",

 ("quiz-master-next","broken_access_control"):
   "qsm_show_disabled_contact_fields / has_alter_table_issue_solved / process_action_failed_submission_"
   "table: gating nonces are printed only on admin-cap pages (not Subscriber-obtainable); sinks are a "
   "self user-meta UI flag, a plugin-generated DDL replay, and POI-without-gadget. Not reachable at "
   "unauth/subscriber/customer.",
 ("quiz-master-next","deserialize"):
   "maybe_unserialize of plugin-serialized sources / admin-gated; POI without a usable gadget ⇒ OOS.",
 ("quiz-master-next","file_upload"):
   "class-question-review-file-upload.php:65/76 is whitelist-gated: wp_check_filetype + in_array($mimes) "
   "(attacker doesn't control $mimes; .php -> type=false) + wp_handle_upload re-check. Safe-filetype ⇒ "
   "explicit FP (recon taint engine missed the guard).",
 ("quiz-master-next","php_object_injection"):
   "POI without a usable gadget; sources are plugin-serialized / admin-gated. OOS.",
 ("quiz-master-next","sql_injection"):
   "tracking.php COUNT(*) are hardcoded strings (axis misread the PHP $data tracker array as SQL); "
   "questions.php/dashboard/quizzes use DB-origin integer ids or are admin PR:H; load_question_data "
   "interpolates {$question_id} but its only caller passes a DB-origin integer + a hardcoded column. "
   "No attacker-controlled concatenation reaches $wpdb.",
 ("quiz-master-next","ssrf"):
   "SSRF is out of scope in Wordfence mode — not hunted.",
 ("quiz-master-next","xss"):
   "Unauth quiz-submit values are stored via htmlspecialchars(ENT_QUOTES)/sanitize_text_field/"
   "sanitize_email; no reflected echo sink and no stored-XSS-to-admin path.",

 ("slim-seo","broken_access_control"):
   "Notification::dismiss is Subscriber+nonce but only flips a fixed notification_dismissed=1 boolean "
   "(no CIA impact ⇒ missing-auth-no-CIA, OOS); the other authz hits are manage_options-gated.",
 ("slim-seo","content_delete"):
   "Admin-gated (manage_options) handlers only.",
 ("slim-seo","header_injection"):
   "Front-end redirect uses modern header() (CR/LF-safe) and the redirect target is admin-configured.",
 ("slim-seo","open_redirect"):
   "Open redirect is a WPScan-only DO-NOT-HUNT class in Wordfence mode, and the target is admin-configured.",
 ("slim-seo","options_write"):
   "Settings save is an admin add_options_page (manage_options) + check_ajax_referer('save'); SEO-meta "
   "writes require edit_post/edit_term (contributor+, above the subscriber/customer ceiling) and run "
   "every field through sanitize_text_field. No unauth/subscriber option write.",
 ("slim-seo","rce"):
   "array_filter() with a literal inline closure — the callable is fixed, not attacker-controlled "
   "(axis engine misread array_filter's 2nd arg as callable injection).",
 ("slim-seo","sql_injection"):
   "Log404 ORDER BY `{$order_by}` {$order} is allowlisted (updated_at/hit/created_at + asc/desc) AND "
   "the route is manage_options; migration SQL depends on $_SESSION set only via the 'migrate' nonce "
   "localized exclusively on the manage_options settings page. Not reachable below admin; other $wpdb "
   "calls are prepared.",
 ("slim-seo","xss"):
   "header/body/footer code echo is admin-intended (add_options_page manage_options + save nonce); "
   "meta XSS requires edit_post (contributor+, above ceiling) + sanitize_text_field. No low-priv setter.",
}

def oum_xss_reason(f: str) -> str:
    fl = f.lower()
    if "page-backend" in fl:
        return ("Admin management/settings screen template, reached only via the plugin's "
                "add_menu_page('manage_options') admin pages (PR:H / admin-sourced values) — above the "
                "unauth/subscriber/customer ceiling and out of scope.")
    return ("Front-end render path is uniformly escaped: description via wp_kses_post, title/address "
            "via esc_attr, custom fields via esc_html/esc_attr, and the inline map JSON via "
            "json_encode(JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT). Admin-configured form "
            "labels are not attacker input. The only raw custom-field output is in the PREMIUM-only "
            "shortcodes (open-user-map-list/-location) not shipped in the free package. No low-priv "
            "stored payload rendered site-wide.")

sp = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(".")
rows = [l.rstrip("\n").split("\t") for l in (sp / "unread_wf.tsv").read_text(encoding="utf-8").splitlines() if l.strip()]

counts = {}
missing = []
for slug, cls, f, ln, src in rows:
    if slug == "open-user-map" and cls == "xss":
        reason = oum_xss_reason(f)
    else:
        reason = R.get((slug, cls))
    if not reason:
        missing.append((slug, cls, f, ln))
        continue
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
