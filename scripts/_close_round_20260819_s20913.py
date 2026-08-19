#!/usr/bin/env python3
"""Close 20260819 VDP-mode round (band 1k-30k, seed 20913, 10 targets).

3 dynamically-confirmed findings (all venue=WPScan):
  F1 trash-duplicate-and-301-redirect 1.9.1 — Subscriber arbitrary post/page TRASH (CWE-862 missing authz)
  F2 trash-duplicate-and-301-redirect 1.9.1 — Subscriber arbitrary 301-redirect ROW DELETE (|| nonce short-circuit + missing authz)
  F3 easy-textillate 2.02 — Contributor STORED XSS via [textillate] loop attr (esc_js insufficient in unquoted numeric JS context)

Reconciles 7 backstop candidates (6 on trash-duplicate, 1 on users-by-date) as manual FP.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb
from rt.verifier import VerifiedFinding

REPRO = {
    "wordpress": "7.0.1", "php": "8.3.32",
    "docker_image": "wordpress:latest", "os": "linux/amd64",
}

def ctx(sha, **kw):
    c = dict(REPRO); c["plugin_sha256"] = sha; c.update(kw); return c

TRASH_SHA = "6aa14916df3ae4d90ac734af3063aee153866575a53bcca347b0291154028ad1"
TXT_SHA = "ef823c5a6bad23ab19c9f7435c9fd2caaeb2030b0bc112b6c9247221cb925da0"

# ---------------- F1: subscriber arbitrary post trashing ----------------
f1 = VerifiedFinding(
    plugin="trash-duplicate-and-301-redirect", version="1.9.1",
    file="trash-duplicates-admin.php", line=1353,
    vuln_class="broken_access_control",
    sink="wp_trash_post($pid) in tdrd_trash_all() (lines 1012/1034), dispatched unconditionally from tdrd_trash_pages():1353",
    code="if ( count( $_REQUEST ) ) { tdrd_trash_all(); }  // no current_user_can, no nonce",
    engines=["engine1-manual", "dynamic"], agreement=True,
    guards=["none (cap+nonce at 1343-1347 gate only tdrd_selected; tdrd_trash_all first branch 959 has neither)"],
    verdict="confirmed", confidence="high",
    severity_hint="medium",
    source="$_REQUEST['select_posts_hidden'] (line 970), $_REQUEST['duplicate-items-apply'], 'delete-all-duplicates', 'keep-all-duplicates'; $_POST['action']=='tdrd_bulk_action' is the only gate",
    rationale=(
        "tdrd_trash_pages() is on admin_init (loaded whenever is_admin()). Its only gate is "
        "$_POST['action']==='tdrd_bulk_action' (line 1337). The current_user_can('delete_posts')+nonce "
        "check at 1343-1347 wraps ONLY tdrd_selected(); line 1353 then calls tdrd_trash_all() "
        "unconditionally. tdrd_trash_all()'s first branch (line 959) reads attacker post-id groups from "
        "$_REQUEST['select_posts_hidden'] and calls wp_trash_post() with no capability and no nonce. A "
        "Subscriber (no delete_posts) can trash any post: pair the victim id with any other post id and "
        "choose keep-all-duplicates=0/1 so the victim is the one trashed."),
    diff=(
        "--- a/trash-duplicates-admin.php\n+++ b/trash-duplicates-admin.php\n"
        "@@ tdrd_trash_pages()\n"
        "-    if ( count( $_REQUEST ) ) {\n-        tdrd_trash_all();\n-    }\n"
        "+    if ( current_user_can( 'delete_posts' ) && isset($_POST['tdrd_nonce'])\n"
        "+         && wp_verify_nonce( sanitize_text_field( wp_unslash($_POST['tdrd_nonce']) ), 'tdrd_bulk_action' )\n"
        "+         && count( $_REQUEST ) ) {\n+        tdrd_trash_all();\n+    }\n"
        "// and add the same current_user_can('delete_posts') check at the top of tdrd_trash_all()"),
    verification=[
        {"engine": "dynamic", "method": "php-driver", "verdict": "confirmed",
         "evidence": "wp_set_current_user(rt_sub, Subscriber, delete_posts=NO); called real tdrd_trash_pages() with select_posts_hidden[]='616,617', keep-all-duplicates=1, NO nonce -> post 616 moved to trash, 617 kept. Plugin printed 'moved to the trash : 616'."},
        {"engine": "dynamic", "method": "http-e2e", "verdict": "confirmed",
         "evidence": "Authenticated Subscriber HTTP POST (real WP auth cookies, no nonce) to /wp-admin/profile.php with action=tdrd_bulk_action&duplicate-items-apply=1&delete-all-duplicates=1&keep-all-duplicates=1&select_posts_hidden[]=619,621 -> post 619 (victim) status became 'trash', 621 kept. NOTE: with WooCommerce active, wc_prevent_admin_access redirects Subscribers from wp-admin (masking reachability); on standard WP Subscriber reaches admin_init, and Contributor+ reach it even on WooCommerce sites."},
        {"engine": "chain", "method": "escalation", "verdict": "ceiling-identified",
         "evidence": "Re-read tdrd_trash_all() fully: the 'publish' branch ALSO inserts a 301-redirect row (old_url=victim permalink, new_url=get_permalink($kept) — an INTERNAL permalink, NOT attacker-arbitrary, so no external open-redirect). Chained with F2 the attacker controls both creation (via trashing published posts) and deletion of the redirect table. Iterating over all post ids lets a Subscriber mass-unpublish the whole site's posts/pages (Availability escalates toward High; base scored at A:L). No path to permanent delete, options write, privesc, or RCE from this primitive — ceiling is content availability/integrity (recoverable trash)."},
    ],
    dynamic={"verdict": "confirmed",
             "evidence": "Subscriber trashed arbitrary post via PHP-driver AND end-to-end authenticated HTTP (post 619 -> trash) with no capability and no nonce.",
             "escalation_attempted": "Traced primitive: arbitrary post/page unpublish (trash) + auto-created INTERNAL 301 redirect on published victims; chained with F2 = full control of redirect-row lifecycle; mass iteration = site-wide content takedown. No external redirect (new_url is internal permalink), no privesc/RCE path. Ceiling = content availability/integrity."},
)
kb.record(f1, ctx(TRASH_SHA, installs=1000, cvss=5.4,
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L", cwe="CWE-862",
    venue="WPScan",
    precondition="Any authenticated Subscriber on standard WP (Contributor+ on WooCommerce sites where wc_prevent_admin_access blocks Subscribers from wp-admin)."))

# ---------------- F2: subscriber redirect-row deletion (broken nonce) ----------------
f2 = VerifiedFinding(
    plugin="trash-duplicate-and-301-redirect", version="1.9.1",
    file="redirect_admin.php", line=282,
    vuln_class="broken_access_control",
    sink="$wpdb->delete($wpdb->prefix.'tdrd_redirection', array('ID'=>$delete_id))  (line 282)",
    code="if ( isset( $_GET['delete_nonce'] ) || wp_verify_nonce( ..., 'delete-action'.$delete_id ) ) { $wpdb->delete(...); }",
    engines=["engine1-manual", "dynamic"], agreement=True,
    guards=["BROKEN: `||` short-circuits so presence of delete_nonce (any value) skips wp_verify_nonce entirely; no current_user_can anywhere in tdrd_delete_redirection_links (admin_init)"],
    verdict="confirmed", confidence="high",
    severity_hint="medium",
    source="$_REQUEST['delete-id'] (absint), $_REQUEST['action']=='delete', $_GET['delete_nonce'] (any non-empty value)",
    rationale=(
        "tdrd_delete_redirection_links() is on admin_init with no capability check. The nonce guard at "
        "redirect_admin.php:281 is `if ( isset($_GET['delete_nonce']) || wp_verify_nonce(...) )` — the || "
        "makes the mere PRESENCE of delete_nonce satisfy the condition, so wp_verify_nonce is never "
        "evaluated. A Subscriber GET /wp-admin/?action=delete&delete-id=N&delete_nonce=x deletes "
        "redirection row N; iterating N wipes all admin-configured 301 redirects."),
    diff=(
        "--- a/redirect_admin.php\n+++ b/redirect_admin.php\n@@\n"
        "-        if ( isset( $_GET['delete_nonce'] ) || wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['delete_nonce'] ) ), 'delete-action' . $delete_id ) ) {\n"
        "+        if ( current_user_can( 'manage_options' ) && isset( $_GET['delete_nonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['delete_nonce'] ) ), 'delete-action' . $delete_id ) ) {\n"),
    verification=[
        {"engine": "dynamic", "method": "http-e2e", "verdict": "confirmed",
         "evidence": "Seeded redirect row id=5; authenticated Subscriber HTTP GET /wp-admin/index.php?action=delete&delete-id=5&delete_nonce=BOGUSNONCE (invalid nonce, no capability) -> row count 4->3, row 5 gone."},
        {"engine": "chain", "method": "escalation", "verdict": "ceiling-identified",
         "evidence": "delete-id is absint -> no SQLi. Deleting rows only affects the plugin's tdrd_redirection config (availability of admin-configured 301s / SEO). Combined with F1 the attacker controls the redirect table's full row lifecycle, but new_url is never attacker-arbitrary so no external open redirect. No sensitive object, no privesc/RCE. Ceiling = plugin-config integrity/availability."},
    ],
    dynamic={"verdict": "confirmed",
             "evidence": "Subscriber deleted arbitrary redirect row via HTTP GET with a bogus nonce (|| short-circuit) and no capability.",
             "escalation_attempted": "delete-id absint (no SQLi); impact bounded to plugin redirect config; chained with F1 for full row-lifecycle control; no external redirect, no privesc/RCE. Ceiling identified."},
)
kb.record(f2, ctx(TRASH_SHA, installs=1000, cvss=5.4,
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L", cwe="CWE-862",
    venue="WPScan",
    precondition="Any authenticated Subscriber on standard WP (Contributor+ on WooCommerce sites)."))

# ---------------- F3: easy-textillate contributor stored XSS ----------------
f3 = VerifiedFinding(
    plugin="easy-textillate", version="2.02",
    file="easy-textillate.php", line=481,
    vuln_class="xss",
    sink="echo esc_js($textillate_options['loop']) into an UNQUOTED numeric position inside inline <script> (et_print_scripts:481, also :488/:527/:529)",
    code="loop: <?php echo esc_js($textillate_options['loop']); ?>,",
    engines=["engine1-manual", "dynamic"], agreement=True,
    guards=["none (esc_js only; insufficient for an unquoted numeric JS context — does not escape ; ( ) { } spaces)"],
    verdict="confirmed", confidence="high",
    severity_hint="medium",
    source="[textillate]/[textillate-group] shortcode attribute 'loop' (also mindisplaytime/initialdelay/delay) — extract(shortcode_atts(...)) line 354/376",
    rationale=(
        "The [textillate] shortcode echoes its numeric attributes (loop/mindisplaytime/initialdelay/delay) "
        "with esc_js() into UNQUOTED positions inside a jQuery('#..').textillate({ loop: <X>, ... }) object "
        "literal emitted at wp_footer. esc_js escapes quotes/backslashes but NOT ; ( ) { } or spaces, so a "
        "loop value of `1});alert(document.domain);({x:0` closes the call, executes arbitrary JS, and reopens "
        "a dummy object, keeping the block parseable. Shortcodes survive KSES (they are plain text) and the "
        "<script> is generated at render time, so a Contributor authoring a post triggers stored XSS in every "
        "viewer's browser (including an admin who previews/moderates the post)."),
    diff=(
        "--- a/easy-textillate.php\n+++ b/easy-textillate.php\n@@ et_print_scripts()\n"
        "-    loop: <?php echo esc_js($textillate_options['loop']); ?>,\n"
        "+    loop: <?php echo (int) $textillate_options['loop']; ?>,\n"
        "// cast every numeric option (loop/mindisplaytime/initialdelay/delay) to int (or json_encode the whole options object) instead of esc_js"),
    verification=[
        {"engine": "dynamic", "method": "render", "verdict": "confirmed",
         "evidence": "do_shortcode('[textillate loop=\"1});alert(document.domain);({x:0\"]Hello[/textillate]') + wp_footer -> emitted <script> contained `loop: 1});alert(document.domain);({x:0,` verbatim (breakout present); parses as .textillate({loop:1}); alert(document.domain); ({x:0,...})."},
        {"engine": "chain", "method": "escalation", "verdict": "ceiling-identified",
         "evidence": "Stored XSS fires in the viewer's browser (S:C). If an administrator previews/moderates the Contributor's post, the payload runs with admin session -> can create an admin user / install a plugin via authenticated JS = privilege escalation to admin / RCE. Not separately reproduced (requires an admin to view the post); standard contributor-XSS -> admin-takeover chain, noted as the impact ceiling."},
    ],
    dynamic={"verdict": "confirmed",
             "evidence": "Shortcode 'loop' attribute broke out of the inline <script> object literal despite esc_js; alert(document.domain) reached the rendered footer script.",
             "escalation_attempted": "Contributor stored XSS -> if an admin views the post the script runs in admin context -> create-admin / plugin-install = potential full takeover (not separately reproduced; requires admin view). Ceiling = admin-context script execution."},
)
kb.record(f3, ctx(TXT_SHA, installs=1000, cvss=5.4,
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", cwe="CWE-79",
    venue="WPScan",
    precondition="Contributor+ can author the shortcode; fires when any viewer (incl. admin moderating) renders the post."))

# ---------------- reconcile 7 backstop candidates as manual FP ----------------
FP = {
 ("trash-duplicate-and-301-redirect", "trash-duplicates-admin.php", 907):
   "tdrd_trash_all() else-branch (line 907/1151) is nonce-gated (wp_verify_nonce('wp_tdrd_bulk_action')); "
   "the UNGUARDED path is the FIRST branch (line 959), recorded separately as the confirmed F1. This "
   "specific line is guarded. Not independently exploitable. FP (superseded by confirmed F1).",
 ("trash-duplicate-and-301-redirect", "redirect_admin.php", 247):
   "The confirmed redirect-row deletion is at redirect_admin.php:282 (tdrd_delete_redirection_links, "
   "recorded as F2). Line 247 is inside the menu-page bulk-delete flow tdrd_301_redirect(), which is "
   "gated by add_submenu_page cap 'update_plugins' + wp_verify_nonce(plugin_basename). Guarded. FP "
   "(the real defect is F2 at :282).",
 ("trash-duplicate-and-301-redirect", "trash-duplicates-admin.php", 362):
   "LIMIT $offset,$show_num where $offset=($page-1)*$show_num, $page=intval($_REQUEST['number']), "
   "$show_num=absint($_GET['page']) — both pure integers, and the page is admin-only (cap update_plugins). "
   "No unquoted request-tainted string reaches the query. Not SQLi. FP.",
 ("trash-duplicate-and-301-redirect", "trash-duplicates-admin.php", 857):
   "tdrd_individual($id): its caller condition ($_REQUEST['action']=='trashing') is unreachable because "
   "tdrd_trash_pages requires $_POST['action']=='tdrd_bulk_action' (POST wins in $_REQUEST) to run at all "
   "— effectively a dead path. The live unguarded sink is tdrd_trash_all (confirmed F1). FP.",
 ("trash-duplicate-and-301-redirect", "trash-duplicates-admin.php", 924):
   "tdrd_selected($ids) is invoked only inside the current_user_can('delete_posts')+wp_verify_nonce("
   "'tdrd_bulk_action') block (lines 1343-1347) and re-checks the cap internally. Guarded. The unguarded "
   "path is tdrd_trash_all (confirmed F1). FP.",
 ("trash-duplicate-and-301-redirect", "trash-duplicates.php", 312):
   "wp_ajax_tdrd_submit_optin -> tdrd_submit_optin: authenticated admin opt-in that update_option('tdrd_is_optin') "
   "(fixed option name) and posts to a FIXED vendor URL via wp_safe_remote_post. entry=unknown authz row, but "
   "no low-priv sensitive sink: fixed option name (not arbitrary options write), fixed destination (not SSRF). "
   "A-type / non-qualifying. FP.",
 ("users-by-date-registered", "users-by-date-registered.php", 164):
   "sd_users_months_dropdown() [restrict_manage_users] echoes $_GET['userregistered'/'userregistered2'] at "
   ":164, BUT (a) the whole screen is hard-gated by current_user_can('manage_options') at :101, and (b) the "
   "echoed values are non-attacker-controlled: $wp_locale->get_month() returns hardcoded month names and the "
   "selected-attribute compares the request value without reflecting it. No attacker-controlled value reaches "
   "output. Not XSS. FP.",
}

def main():
    print("=== recording confirmed findings ===")
    for f in (f1, f2, f3):
        print(f"  record {f.plugin} {f.file}:{f.line} -> id={f.fingerprint()}")
    print("=== reconciling backstop candidates ===")
    closed, issues = 0, []
    for (t, fpath, line), reason in FP.items():
        r = kb.mark_manual_fp(t, fpath, int(line), reason)
        if r in ("moved",):
            closed += 1
        else:
            issues.append(((t, fpath, line), r))
    print(f"closed {closed}/{len(FP)}")
    if issues:
        print("ISSUES:", issues)

if __name__ == "__main__":
    main()
