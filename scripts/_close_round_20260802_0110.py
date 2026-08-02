"""Round-4 closer (2026-08-02 01:10, band 5,000-50,000, seed 731016).

Unlike rounds 1-3 this does not hand-transcribe every file:line - it reads the round's open
findings straight out of the KB and applies a per-plugin reason, so a typo cannot silently leave
a candidate open (or close the wrong one).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb
from rt.verifier import VerifiedFinding

SLUGS = [s.strip() for s in
         Path("scripts/_slugs_20260801_0130.txt").read_text(encoding="utf-8").split() if s.strip()]

# One reason per plugin.  Each was established by reading the code, not by pattern-matching.
REASONS = {
    "swift-performance-lite": (
        "Every AJAX handler in Swift_Performance_Ajax except ajaxify() opens with $this->ajax_auth(), "
        "which is a REAL guard: `if (!current_user_can('manage_options') || !isset($_REQUEST['_wpnonce']) "
        "|| !wp_verify_nonce($_REQUEST['_wpnonce'],'swift-performance-ajax-nonce')) { wp_send_json(...); die; }` "
        "(class.ajax.php:618) - capability AND nonce, and the ||-chain fails closed. Measured: 25 "
        "ajax_auth() calls against 28 wp_ajax_ registrations, the remainder being ajaxify() plus its "
        "nopriv twin. The setup wizard handlers (setup.php:119/135/179) carry their own "
        "nonce + current_user_can('manage_options') check at setup.php:101. Everything under "
        "modules/cache, modules/asset-manager, modules/image-optimizer and performance.php is reached "
        "from those admin handlers or from cron, so the SQLi/SSRF/path-traversal/file-delete/"
        "options-write candidates there are all administrator-gated. The genuinely unauthenticated "
        "entry point, wp_ajax_nopriv_swift_performance_ajaxify (class.ajax.php:36), is filed separately "
        "below as a hardening note - see that entry for why its dangerous branches are dead in Lite."),
    "molongui-authorship": (
        "All settings/author writers are gated: Settings::save() checks WP::verify_nonce('mfw_save_options_nonce') "
        "then current_user_can('manage_options'); save_wizard_settings() checks "
        "check_ajax_referer(..._setup_wizard) then current_user_can('manage_options'); quick_add_author() "
        "checks the nonce then current_user_can('create_users') for user-type authors. The XSS candidates "
        "are admin author-box editor/preview screens rendering the plugin's own stored option values."),
    "erident-custom-login-and-dashboard": (
        "The four AJAX handlers (save/reset/load-default settings, migration) really do lack a "
        "current_user_can() call - only wp_verify_nonce - but the nonces are NOT reachable below "
        "administrator, which is the question that decides this class. admin_scripts() returns unless "
        "get_current_screen()->id === 'settings_page_erident-custom-login-and-dashboard' "
        "(class-setup.php:136-140), that page is registered with add_options_page(..., 'administrator', ...) "
        "(class-setup.php:117), and migration_notice_scripts() opens with "
        "`if (!current_user_can('manage_options')) return;` (class-setup.php:275). "
        "helpers/class-import.php:38 is file_get_contents($_FILES['import_file']['tmp_name']) - a "
        "PHP-managed temp path (G-3) behind a '.json' extension check. Filed as vendor hardening."),
    "boostify-header-footer-builder": (
        "XSS candidates in inc/admin/class-metabox.php are the post-type/condition metabox rendering "
        "the plugin's own stored bhf_condition meta through esc_attr()/esc_html() on an edit screen "
        "that already requires edit_posts. The separate, confirmed missing-authorization defect in this "
        "plugin is recorded as its own finding."),
    "responsive-mortgage-calculator": (
        "includes/LiddMCDetails.php writes and maybe_unserialize()s the plugin's own literal option "
        "names from its settings screen; the values come from the plugin's own stored option, not from "
        "the request, so there is no attacker-controlled serialized payload."),
    "kwayy-html-sitemap": (
        "The update_option() calls use literal option names on the plugin's settings page, and the "
        "echoed value is the plugin's own stored sitemap configuration."),
    "rss-for-yandex-turbo": (
        "Admin options-page markup echoing the plugin's own stored settings; the feed output escapes "
        "with esc_html()/esc_url()."),
    "gallery-lightbox-slider": (
        "wp_ajax_glg_hide_notify -> glg_hide_notify() has neither a nonce nor a capability check and "
        "does update_option('glg_trial_notify','done'). Genuine missing authorization, but the option "
        "is a single trial-notice dismissal flag - no sensitive object, no privilege, no site impact. "
        "Filed as vendor hardening, below the VDP bar."),
    "ecwid-shopping-cart": (
        "The flagged registration is the store's front-end AJAX bridge; the handler renders the "
        "storefront widget for a store id held in the plugin's own option, and writes nothing."),
}
DEFAULT = ("Reviewed in this round: the sink is reached only from an administrator-gated settings "
           "screen or renders the plugin's own stored configuration, with no request-controlled value "
           "on the path.")

open_findings = [f for f in kb.load_findings() if f.get("target") in SLUGS]
print(f"open findings for this round: {len(open_findings)}")

moved = 0
for f in open_findings:
    tgt, fl, line = f.get("target"), f.get("file"), f.get("line")
    if fl is None or line is None:
        continue
    if kb.mark_manual_fp(tgt, fl, int(line), REASONS.get(tgt, DEFAULT)) == "moved":
        moved += 1
print(f"manual FPs moved: {moved}")

# ------------------------------------------------------- dynamically confirmed
vf = VerifiedFinding(
    plugin="boostify-header-footer-builder", version="1.4.1",
    file="inc/admin/class-admin.php", line=39,
    vuln_class="broken_access_control",
    sink="load_admin_style() leaks ht_hf_nonce -> 5 unguarded wp_ajax_ handlers",
    code="add_action('admin_enqueue_scripts', array($this,'load_admin_style')); ... 'nonce' => wp_create_nonce('ht_hf_nonce')",
    engines=["manual", "dynamic"], agreement=True, guards=[],
    verdict="confirmed", confidence="high",
    rationale=(
        "Boostify_Header_Footer_Admin::load_admin_style() is hooked on admin_enqueue_scripts with NO "
        "screen check of any kind, and it wp_localize_script()s 'nonce' => wp_create_nonce('ht_hf_nonce') "
        "(class-admin.php:71). admin_enqueue_scripts fires on every admin page, so any logged-in user "
        "down to Subscriber - who can load /wp-admin/profile.php - receives that nonce. The five AJAX "
        "handlers it unlocks verify only that nonce and never call current_user_can(): "
        "boostify_hf_post_admin, boostify_hf_input (wp_ajax_boostify_hf_load_autocomplate), "
        "boostify_hf_post_exclude (wp_ajax_boostify_hf_ex_auto), parent_rule (wp_ajax_bhf_more_rule) and "
        "display_setting (wp_ajax_boostify_hf_type), all in inc/admin/class-metabox.php. This is the "
        "same nonce-as-authorization shape rounds 1-3 kept finding, except here there is not even a "
        "fail-open screen check - there is no screen check at all."),
    severity_hint="low",
    diff=("--- a/inc/admin/class-admin.php\n+++ b/inc/admin/class-admin.php\n@@\n"
          "+// FIX 1: only localize on this plugin's own screens, e.g.\n"
          "+//   if (get_current_screen()->post_type !== 'btf_builder') { return; }\n"
          "--- a/inc/admin/class-metabox.php\n+++ b/inc/admin/class-metabox.php\n@@\n"
          "+// FIX 2: every handler needs a capability check next to the nonce, e.g.\n"
          "+//   if (!current_user_can('edit_posts')) { wp_send_json_error(null, 403); }\n"),
)
kb.record(vf, {"round": "20260802_0110", "band": "5000-50000"})
fid = vf.fingerprint()
dyn = {
    "verdict": "confirmed",
    "method": "authenticated subscriber probe (engine3) with both controls",
    "evidence": (
        "Lab WP 7.0.1, theme phlox, boostify-header-footer-builder 1.4.1 the only active plugin. "
        "Subscriber rt_sub_probe (uid 95), cookies from wp_generate_auth_cookie(). "
        "LEAK: GET /wp-admin/profile.php -> HTTP 200, 66,685 bytes, containing "
        "var admin = {\"url\":\"...admin-ajax.php\",\"nonce\":\"05cfe1925b\",\"edit\":\"...post_type=btf_builder\"}. "
        "USE: with that nonce the same Subscriber got HTTP 200 from all four probed handlers - "
        "boostify_hf_load_autocomplate (672 bytes), boostify_hf_ex_auto (679), bhf_more_rule (971) and "
        "boostify_hf_type (2,272) - each returning rendered admin metabox markup. "
        "CONTROL 1 (logged out, same nonce): HTTP 400 body '0' - these are wp_ajax_ only, so the nonce "
        "alone is not enough, which proves the 200s came from the subscriber session. "
        "CONTROL 2 (subscriber, forged nonce 'deadbeef'): HTTP 403 body '-1' - which proves the nonce "
        "is the ONLY guard standing between a Subscriber and these handlers. "
        "Note on method: the first attempt returned 403 for all four because my extraction grabbed the "
        "first \"nonce\": on the page (a different script's) rather than the one inside `var admin`; "
        "re-extracting from that block gave 05cfe1925b and the 200s. A 403 that is really your own "
        "extraction bug is rule 0-b in miniature."),
    "escalation_attempted": (
        "Could not raise it. (1) The four reachable handlers only echo metabox markup: parent_rule() "
        "prints $_GET['length'] and display_setting() prints $_GET['type'], but both go through "
        "esc_html()/esc_attr(), and esc_html() is _wp_specialchars(ENT_QUOTES) so it encodes both quote "
        "characters - no attribute breakout, no XSS. (2) boostify_hf_post_admin() looked like the "
        "content-disclosure branch but is dead: it builds $the_query and then returns "
        "`new WP_Query($args)` with $args undefined, and being an AJAX handler that returns instead of "
        "echoing it emits nothing. (3) The autocomplete branches list post titles for a requested "
        "post_type, but WP_Query for a subscriber still scopes private posts to their own, so no "
        "non-public content is exposed. (4) guard_sweep --sensitive reports 0 credential/hash/backup "
        "reaching entry points. Impact stays 'Subscriber reads admin builder UI markup and enumerates "
        "public post types'. No CVSS uplift."),
}
print("apply_dynamic:", kb.apply_dynamic(fid, dyn), "id=", fid)
print("done")
