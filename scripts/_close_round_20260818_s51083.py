#!/usr/bin/env python3
"""Close 20260818 VDP-mode round (band 1k-100k, seed 51083, 20 targets).

Zero dynamically-confirmed / zero VDP-qualifying findings. All 20 targets were read to
conclusion by a 20-agent VDP-mode source-read fan-out + per-candidate skeptic verification
(engine1), cross-checked against the H-7c guard_sweep --sensitive sweep (sensitive-object
reach = 0 across all 20) and the H-7d grep sweeps. The 6 backstop candidates below are
false positives / non-submittable for the per-(target,file,line) reason recorded here.
Recurring roots this round: (a) core-hook-supplied identifiers, not attacker-arbitrary
(taxonomy term id, screen-option self-store); (b) admin-only nonce provenance (nonce minted
only inside a manage_options-gated page); (c) capability-gated write paths (Settings API /
manage_options); (d) lookup-key-only request values never reflected; (e) a genuinely
missing-authz unauth handler whose only sink is a fixed-vendor marketing-list subscription
(no sensitive-object reach, account-creation branch dead by default) = non-qualifying.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

# key: (target, file, line) -> reason
REASON = {
 ("page-menu", "pagemenu.php", 243):
   "save_taxonomy_meta_box(): update_option(\"taxonomy_$t_id\", $term_meta). $t_id is the term_id "
   "passed by the core create_{tax}/edited_{tax} hook, NOT attacker-arbitrary; the option NAME is "
   "pinned to the literal 'taxonomy_' prefix + a legitimate term id, so this is not the "
   "arbitrary-options-update shape. Reaching the hook requires manage_categories (editor+) via "
   "wp_insert_term/wp_update_term; $term_meta is only re-read on the admin term-edit screen. "
   "Capability-gated, no attacker-controlled option name, no core option touched. A-type. FP.",
 ("page-menu", "pagemenu.php", 169):
   "unauth pgm_listitems(): echo wp_nav_menu(['menu'=>$_REQUEST['menuid']]). menuid is consumed "
   "ONLY as a menu-lookup key (wp_get_nav_menu_object -> get_term int-cast / get_term_by prepared) "
   "and is never reflected into output; wp_nav_menu emits admin-defined, walker-escaped item "
   "titles, not the request value. Fan-out reader + skeptic both confirmed menuid never reaches "
   "output. No reflected XSS. FP.",
 ("delete-old-posts-programmatically", "inc/class-delete-old-posts-redirects.php", 336):
   "deloldp_redirectGlobal() (admin_post_redirects_global): update_option('deloldp-post-days-option', "
   "$obj) is guarded by wp_verify_nonce($_POST['redirects_global_nonce_field'],'redirects_global'); "
   "that nonce is minted only at redirects.php:176 INSIDE the manage_options-gated redirects page, so "
   "a subscriber cannot obtain/forge it (effective authz gate, not publicly exposed). The stored "
   "object is a plugin-built settings object (params->global_redirect_url via esc_url_raw) read back "
   "with maybe_unserialize -- a self-store by a privileged actor, no attacker-supplied serialized "
   "bytes cross any boundary. No POI. FP.",
 ("delete-old-posts-programmatically", "inc/class-delete-old-posts-filters.php", 141):
   "update_option('delop_filters', $filtersOptions): fixed option name, manage_options + nonce guarded "
   "(cross-verify: nonce). Ordinary admin settings save. FP.",
 ("delete-old-posts-programmatically", "inc/class-delete-old-posts-redirects.php", 151):
   "deloldpRedirects() render callback of the manage_options-gated admin submenu: "
   "update_user_meta(get_current_user_id(),'redirects_per_page',$_POST['wp_screen_options']['value']). "
   "The write targets the CURRENT user's OWN screen-option meta, read back via get_user_meta/"
   "maybe_unserialize. Reaching it requires being on the plugin admin page (manage_options) and is "
   "self-injection into one's own user_meta -- no privilege boundary crossed, no lower-priv "
   "attacker-supplied serialized object. FP.",
 ("sailthru-widget", "widget.subscribe.php", 71):
   "wp_ajax_nopriv_add_subscriber -> add_subscriber(): guarded only by wp_verify_nonce("
   "$_POST['sailthru_nonce'],'add_subscriber_nonce'); the nonce is minted on the PUBLIC widget render "
   "(views/widget.subscribe.display.php:28) so it is a public CSRF token, not authz -- authz is "
   "effectively missing. But the handler's only effects are (a) query/subscribe the attacker-supplied "
   "email to the site's Sailthru list via the site's API credentials to the FIXED vendor host "
   "api.sailthru.com (not SSRF; credentials never returned to caller), and (b) create_wp_account(), "
   "which is DEAD on a default install -- it is gated by has_filter('sailthru_user_registration_enable') "
   "and the plugin NEVER registers that filter (only apply_filters/has_filter/remove_filter exist). "
   "guard_sweep --sensitive: sensitive-object reach = 0. Net: unauth marketing-list subscription "
   "abuse / Sailthru-side email enumeration = CWE-862 low-impact, no WP-side state change, no "
   "sensitive-object reach -> non-qualifying for Patchstack/Wordfence. Genuine-but-non-submittable. FP.",
}

def main():
    closed, missing = 0, []
    seen = set()
    for e in list(kb.load_findings()):
        if str(e.get("status", "")).lower() != "candidate":
            continue
        key = (e.get("target"), e.get("file"), int(e.get("line", -1)))
        reason = REASON.get(key)
        if not reason:
            continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        if isinstance(r, str) and r in ("not_found", "refused_confirmed"):
            missing.append((key, r))
        else:
            closed += 1
            seen.add(key)
    print("closed:", closed)
    unseen = [k for k in REASON if k not in seen]
    if unseen:
        print("NOT MATCHED (no candidate record found):", unseen)
    if missing:
        print("mark issues:", missing)

if __name__ == "__main__":
    main()
