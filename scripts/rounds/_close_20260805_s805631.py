"""Close the round's reviewed candidates. One reason per plugin = what engine 1 actually found.

Run AFTER the manual read, never to make the gate green on unread rows.
"""
import sys, pathlib, re
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

CONFIRMED = "76374180c7fc13d6"   # elegro-payment auth bypass, confirmed dynamically

# Correct detections of the SAME defect as CONFIRMED - not false positives.
DUPES = {
    "ac8f37dbb2a3a883": "engine 8 row for the same unauthenticated IPN handler (check_ipn_response, "
                        "elegro-payment.php:195); the guard it lacks is the one confirmed at :206",
    "26d5ea24e2f29bcc": "engine 4 row for the registration of that same route "
                        "(add_action('woocommerce_api_wc_elegro_payment') at elegro-payment.php:68)",
}

REASONS = {
 "wonderplugin-slider-lite":
   "Read in full. Every AJAX/admin-post handler is gated by check_ajax_referer/check_admin_referer "
   "PLUS current_user_can($settings['userrole']), and userrole defaults to 'manage_options' "
   "(class-wonderplugin-slider-model.php:1704-1708). customjs is unset() for non-admins and all "
   "string values pass wp_kses_post. The REST route /itemlist requires current_user_can('edit_posts'). "
   "The two starred axis rows are tool artifacts: axes/rce 'variable function call' matched "
   "`INSERT INTO $table_name (` inside SQL strings (the plugin has no variable function call at all), "
   "and axes/authbypass 'secret compared with ==' matched `$key == $default_lang`, where $key is the "
   "loop variable of foreach($languages as $key => $lang). Admin-authored slider markup rendering "
   "unescaped is by design and admin-only.",
 "manual-image-crop":
   "Read in full at v1.14, which is guarded correctly: mic_ajax_authorize_crop_image / "
   "mic_ajax_authorize_editor_window run at priority 1 on the same hooks and enforce "
   "check_ajax_referer('mic_crop') + get_post_type()==='attachment' + "
   "current_user_can('edit_post', $attachment_id), each terminating via wp_send_json/wp_die. The "
   "priority-5 handlers (handleGifCrop, handlePhotonCrop) read the SAME attachmentId parameter and "
   "only add filters, so there is no parameter-confusion gap. Engine 8's 5 NO-GUARD rows are a "
   "known blind spot: the guard lives in a separate function on the same hook at an earlier "
   "priority. NOTE: v1.13 and earlier lack this layer entirely - tracked separately as an n-day.",
 "remove-admin-menus-by-role":
   "Read in full. The settings page callback is registered with add_menu_page(..., 'manage_options', "
   "...) at :142 and the save path calls check_admin_referer('rambr') at :274, so the only writer of "
   "the serialized profile columns is an administrator holding a valid nonce. The unserialize() calls "
   "at :156/:158/:160 and :356-358 therefore read data no lower-privileged user can influence - "
   "second-order only, with no privilege boundary crossed. The $wpdb->query at :339 uses "
   "$wpdb->prepare with %s/%d placeholders.",
 "cf7-invisible-recaptcha":
   "Read in full. The two 'SSRF' rows are wp_remote_get(add_query_arg(array(...), "
   "'https://www.google.com/recaptcha/api/siteverify')) - the HOST is a hardcoded literal and the "
   "attacker controls only query parameters, so the request destination cannot be redirected. The "
   "three stored-XSS rows read options written solely by the settings page, which is registered "
   "add_menu_page(..., 'manage_options', ...) at :41 and nonce-checked at :61; admin-only authoring "
   "is out of scope at both vendors. The nopriv handler vsz_cf7_vsz_cf7_secret_key_callback fails "
   "closed - omitting ajax_nonce skips the whole body rather than bypassing it.",
 "variation-price-display":
   "Read in full. wpx_dismiss_notice() is nonce-gated and writes a FIXED option name "
   "('wpx_notice_dismissed_date') with a server-generated current_time('timestamp'). No "
   "attacker-controlled data reaches the write, and neither the option name nor the value is "
   "influenced by the request, so subscriber reachability carries no impact.",
 "themezee-toolkit":
   "Read in full. $active_tab is allowlisted before it is echoed: "
   "array_key_exists($_GET['tab'], ThemeZee_Plugins_Page::get_settings_tabs()) at "
   "includes/admin/class-themezee-plugins-page.php:55, falling back to 'overview'. Only known tab "
   "keys can reach the unescaped echo at :79, so the value is not attacker-controlled.",
 "email-customizer-for-woocommerce":
   "Read in full. thwecm_deactivation_reason() is nonce-gated (check_ajax_referer("
   "'thwecm_deactivate_nonce')) and its only write is update_user_meta(get_current_user_id(), ...) - "
   "the caller's OWN user meta, so there is no cross-user or privilege boundary. The remaining "
   "semgrep row is a hardcoded vendor host, already suppressed by the precision layer.",
 "elegro-payment":
   "The LFI row is file_get_contents('php://input') - the request body, not a user-controlled path.",
}

rows = []
for line in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    m = re.match(r"(\S+)\s+(\S+):(\d+)\s+\[([^\]]+)\]\s+id=([0-9a-f]+)", line.strip())
    if m:
        rows.append({"slug": m.group(1), "file": m.group(2), "line": int(m.group(3)),
                     "cls": m.group(4), "id": m.group(5)})

counts = {}
for r in rows:
    if r["id"] in DUPES:
        res = kb.mark_duplicate_of(r["id"], CONFIRMED, DUPES[r["id"]])
    else:
        reason = REASONS.get(r["slug"])
        if not reason:
            print(f"  [SKIP] no reason recorded for {r['slug']} - not closing it")
            counts["skipped"] = counts.get("skipped", 0) + 1
            continue
        res = kb.mark_manual_fp(r["slug"], r["file"], r["line"], reason)
    counts[res] = counts.get(res, 0) + 1
    if res not in ("moved", "linked"):
        print(f"  [{res}] {r['slug']} {r['file']}:{r['line']} id={r['id']}")

print("closed:", counts, f"(of {len(rows)} rows)")
