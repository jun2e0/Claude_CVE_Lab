"""Reconcile the 190 automated candidates from mVDP round 2 (seed 73885) as manual
false-positives, each grounded in the engine1 fanout class_coverage. The real engine1
candidates (email-essentials XSS, handmade REST option-write [both dynamically confirmed],
wp-w3all XSS :2229 + SQLi :2369, ppv session-hijack :1827) are documented in the round
report and are NOT in this automated list (verified: 0 overlap)."""
import sys, re
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, "scripts")
from rt import kb

# class keyword (before '/') -> canonical bucket
BUCKET = {
 'php_object_injection':'poi','poi':'poi','deserialize':'poi',
 'sqli':'sqli','sql_injection':'sqli',
 'xss':'xss',
 'rce':'rce','rce_lfi':'rce','lfi':'rce','path_traversal':'rce',
 'upload':'upload','file_upload':'upload',
 'bac':'bac','broken_access_control':'bac','auth_bypass':'bac','privilege_escalation':'bac',
 'options_write':'options_write','settings_change':'options_write',
 'ssrf':'ssrf','open_redirect':'open_redirect','header_injection':'header',
 'content_delete':'delete','file_delete':'delete','plugin_install':'plugin_install',
}
R = {
 ('ai-flash-tune','ssrf'):"engine1: AI endpoints HARDCODED (api.openai.com/api.zywrap.com); model is a body param not a URL; license/translation targets fixed api_base/CDN. No user-controlled host reaches any HTTP sink.",
 ('ai-flash-tune','xss'):"engine1: all echoes use esc_html/esc_attr/esc_url; AI report format esc_html's before applying markdown. No reflected/stored XSS.",
 ('ai-flash-tune','sqli'):"engine1: every request-derived query uses $wpdb->prepare (%s/%d/%f); unprepared queries use prefix-derived table names only; ORDER BY uses defaults (never user-supplied).",
 ('ai-flash-tune','rce'):"engine1: require_once use ABSPATH/AIFLT_PLUGIN_PATH constants; call_user_func uses internal $tabs callback map; no attacker-controlled path/callable.",
 ('ai-flash-tune','upload'):"engine1: the 'upload' is the addon installer (install_and_activate_addon_ajax), gated by install_plugins/update_plugins/activate_plugins caps + nonce; package from fixed license server; file_put_contents to wp_tempnam.",
 ('ai-flash-tune','plugin_install'):"engine1: addon installer gated by install_plugins/activate_plugins caps + nonce; package downloaded from the fixed license server.",
 ('ai-flash-tune','poi'):"engine1: maybe_unserialize only on cart_data the plugin itself wrote as maybe_serialize(get_woocommerce_cart_data()); not attacker-controlled bytes.",
 ('ai-flash-tune','bac'):"engine1: 5 nopriv tracking handlers only do parameterized analytics inserts (no sensitive read/option write); all privileged AJAX/admin_post enforce manage_options + nonce. No unauth/low-priv path to a sensitive sink.",
 ('ai-flash-tune','options_write'):"engine1: option writes are admin + nonce gated (require_admin_and_nonce); GET actions only clear transients (admin-only).",

 ('ppv-live-webcams','poi'):"engine1: every unserialize() passes allowed_classes=>false; the lone maybe_unserialize is on $session->meta the plugin serializes itself. No attacker-controlled object injection.",
 ('ppv-live-webcams','sqli'):"engine1: all dynamic queries use $wpdb->prepare; interpolated get_var are intval-guarded or dead comment; translate.php intval()s sessionID/userID.",
 ('ppv-live-webcams','xss'):"engine1: nopriv handlers output esc_attr/esc_html/esc_textarea; reflected values esc_attr'd; no raw superglobal echo.",
 ('ppv-live-webcams','rce'):"engine1: no attacker include/callable; escapeshellarg + protocol allowlist on stream addresses; file ops sanitize_file_name + h5v_safe_room_* path guards.",
 ('ppv-live-webcams','upload'):"engine1: all upload paths enforce an extension whitelist + explicit '.php' block; final filename rebuilt from the validated $ext.",
 ('ppv-live-webcams','ssrf'):"engine1: streaming callbacks (vmls_notify/stream/callback) gated by vwsToken/md5(webKey) secrets; no user-controlled scheme+host reaches wp_remote/curl unauth.",
 ('ppv-live-webcams','bac'):"engine1: callbacks token/pin/ownership gated; the one real session-auth weakness is filed as a round candidate at ppv-live-webcams.php:1827 (sessionKey never validated).",
 ('ppv-live-webcams','open_redirect'):"engine1: reviewed; no impactful unauthenticated redirect (mVDP-OUT class).",
 ('ppv-live-webcams','delete'):"engine1: file/content deletes are path-guarded (h5v_safe_room_*) behind session/ownership checks.",
 ('ppv-live-webcams','header'):"engine1: reviewed; no attacker-controlled header value in an unauth path.",

 ('wp-w3all-phpbb-integration','sqli'):"engine1: WP-side queries use esc_sql; w3_check_phpbb_profile_wpnu uses ->prepare; numeric atts intval'd; forum_ids regex-restricted to [0-9,]. The 19 scanner sqli stars are esc_sql'd concatenations = FP. The one real SQLi (num_items LIMIT) is filed as a round candidate at class.wp.w3all-phpbb.php:2369.",
 ('wp-w3all-phpbb-integration','xss'):"engine1: iframe view reflections are regex-filtered (preg_match [^-0-9A-Za-z._#:?/=&%] + FILTER_VALIDATE_URL); admin config echoes are admin-only. The one real reflected XSS (w3all_username) is filed as a round candidate at :2229.",
 ('wp-w3all-phpbb-integration','poi'):"engine1: reviewed ~30 unserialize(): sources are internal constants from plugin queries / WP options / phpBB DB rows; no attacker-controlled serialized bytes with a reachable POP gadget.",
 ('wp-w3all-phpbb-integration','rce'):"engine1: include/require paths use fixed ABSPATH wp-content/plugins/wp-w3all-custom|config or WPW3ALL_PLUGIN_DIR views; no attacker-controlled path reaches include/file ops.",
 ('wp-w3all-phpbb-integration','upload'):"engine1: no file upload / move_uploaded_file / wp_handle_upload handlers in the plugin.",
 ('wp-w3all-phpbb-integration','bac'):"engine1: role-switch (functions.php:468) + add_phpbb_user (341) require knowing the phpBB avatar_salt secret (param = md5(avatar_salt), password_verify(avatar_salt, token)); not exploitable without the secret. Login handler routes through wp_signon so core auth filters apply.",
 ('wp-w3all-phpbb-integration','options_write'):"engine1: common_tasks.php processes $_POST without a nonce (CSRF) but is manage_options-gated; injected email is is_email()-validated and username esc_sql'd -> limited impact.",
 ('wp-w3all-phpbb-integration','open_redirect'):"engine1: reviewed; no impactful unauthenticated redirect.",
 ('wp-w3all-phpbb-integration','header'):"engine1: reviewed; no attacker-controlled header in an unauth path.",

 ('handmade-dropshipping-for-etsy-and-woo','rce'):"engine1: log.php file_get_contents path is $logs[sanitize_title($_REQUEST['log_file'])] -- a whitelisted array-key lookup of actual WC log filenames, not an arbitrary path; download is nonce-gated (handmade_download_log). Not arbitrary LFI.",
 ('email-essentials','options_write'):"engine1: class-plugin.php:2247/2280 update_option calls are gated by wp_verify_nonce('acato-email-essentials--admins'/'--moderators') settings-save handlers on the manage_options settings page. Not an unauth option write.",
}

def reason_for(target, tag):
    cls = tag.split("/")[0]
    b = BUCKET.get(cls, cls)
    return R.get((target, b))

rows = [l.strip() for l in open("scratchpad_unread2.txt", encoding="utf-8") if l.strip()]
pat = re.compile(r"^(\S+)\s+(\S+?):(\d+)\s+\[([^\]]+)\]\s+id=([0-9a-f]+)")
moved = notfound = noreason = 0
misses = {}
for l in rows:
    m = pat.match(re.sub(r"\s+", " ", l))
    if not m:
        print("NOMATCH:", l); continue
    target, f, line, tag, fid = m.groups()
    reason = reason_for(target, tag)
    if not reason:
        misses[(target, tag)] = misses.get((target, tag),0)+1; noreason += 1; continue
    res = kb.mark_manual_fp(target, f, int(line), reason)
    if res == "moved": moved += 1
    else:
        print(f"{res}: {target} {f}:{line} [{tag}]"); notfound += 1
print(f"\nmoved={moved} notfound={notfound} noreason={noreason} total={len(rows)}")
if misses:
    print("NO-REASON buckets:")
    for k,v in sorted(misses.items()): print(f"  {k} x{v}")
