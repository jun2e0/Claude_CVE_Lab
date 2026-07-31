"""Round 2026-07-31 21:30 manual FP batch (band 50k-1M, seed 731010, 20 targets).

No new finding this round. All 14 candidates resolved by reading; the notable ones are
recorded here because two of them are *recently patched* code where the interesting
question was whether the fix was complete (R46 lesson), not whether a scanner flagged it.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

PHOTO_GALLERY = (
    "photo-gallery 1.8.42. The 6 filemanager/UploadHandler.php candidates left over as "
    "needs_review by an earlier round are administrator-level, closed at the MINT SITE.\n"
    "UploadHandler.php instantiates the uploader at FILE SCOPE (line 23), so the first question "
    "was direct requestability — it is guarded: the file opens with "
    "if (function_exists('current_user_can')) { if (!current_user_can(BWG()->options->permissions)) "
    "die('Access Denied'); } else { die('Access Denied'); }, so a request that does not go through "
    "WordPress dies on the else branch.\n"
    "The only in-WP route is bwg_upl() (photo-gallery.php:949, registered wp_ajax_bwg_upl at :157 "
    "— authenticated, NO nopriv twin), which checks WDWLibrary::verify_nonce('bwg_upl') and no "
    "capability. That helper is a real check (framework/WDWLibrary.php:723 returns a bool and the "
    "caller does if(!...) die()) — not the 'nonce called, result discarded' shape seen elsewhere "
    "today. The bwg_upl nonce is minted in three places (photo-gallery.php:681, "
    "filemanager/controller.php:741, filemanager/view.php:251); the first rides the bwg_admin "
    "script, which register_admin_scripts() only REGISTERS — it is enqueued solely by "
    "admin/views/AdminView.php:11 and admin/views/Options.php:8, i.e. the plugin's own admin pages, "
    "and in the FREE version admin_menu() forces $permissions = 'manage_options' "
    "(photo-gallery.php:470). WordPress nonces are user-bound, so no lower role can replay it. "
    "BWGOptions.php:308 defaults permissions to 'manage_options' and :380 clamps any other value "
    "to that unless it is moderate_comments/publish_posts/edit_posts, which only Pro exposes.\n"
    "Hardening note, not a finding: accept_file_types allows svg and zip. Administrator-only, and "
    "administrators can upload SVG through other means anyway.\n"
    "The unauthenticated entry points are benign: wp_ajax_nopriv_bwg_captcha renders a captcha "
    "image, and wp_ajax_nopriv_bwg_frontend_data (frontend_data(), :717) renders the public "
    "gallery shortcode with every id intval()'d; its one string parameter, current_url, is "
    "sanitize_url()'d on input, has quotes stripped (BWGViewGalleryBox.php:16) and is esc_url()'d "
    "on output."
)

UCE = (
    "ultimate-category-excluder 1.7. ksuce_process() (ultimate-category-excluder.php:138) does "
    "update_option('ksuceExcludes', $options) straight out of five $_POST members with no "
    "sanitisation, which is what the interprocedural dataflow saw. Both guards are at the caller, "
    "one line apart: the settings screen is add_options_page(..., 'manage_options', ...) at :56, "
    "and :61 runs check_admin_referer('uce_form') immediately before :62 calls ksuce_process(). "
    "Administrator + nonce, so PR:H and no CSRF. The unsanitised array is stored and rendered back "
    "on the same manage_options screen, i.e. self-XSS at worst."
)

CUSTOM_FONTS = (
    "custom-fonts 2.1.17. Bsf_Custom_Fonts_Taxonomy::update_font_links() writes "
    "update_option('taxonomy_bsf_custom_fonts_{term_id}', $posted) with $posted unfiltered "
    "(class-bsf-custom-fonts-taxonomy.php:216). Its only request-reachable caller is "
    "Bsf_Custom_Fonts_Admin::save_metadata() (class-bsf-custom-fonts-admin.php:523), which opens "
    "with wp_verify_nonce($_POST['bsf_custom_font_nonce'], basename(__FILE__)) and returns on "
    "failure, and is hooked to created_/edited_ term actions (:70-71) — so WordPress has already "
    "enforced the taxonomy's edit_terms capability before it runs. The other two callers are "
    "one-time upgrade routines in plugin-update/.\n"
    "HARDENING DEBT worth recording: the taxonomy is registered with "
    "'capabilities' => array( self::$capability ) (class-bsf-custom-fonts-taxonomy.php:104) — a "
    "NUMERICALLY INDEXED array. register_taxonomy() merges capabilities by STRING KEY "
    "(manage_terms/edit_terms/delete_terms/assign_terms), so the intended 'edit_theme_options' "
    "(:41, administrator) is never applied and the core defaults stand, which puts edit_terms at "
    "manage_categories = Editor. Not submitted: on single-site WordPress an Editor holds "
    "unfiltered_html, so anything they could inject through a font URL they can already inject "
    "through a post. The defect is that the plugin's stated capability is silently not in force."
)

EGF = (
    "easy-google-fonts 2.0.4. The update_option candidate is the easy-google-fonts/v1 api_key "
    "REST route (src/includes/api.php:44-66). Both methods carry an explicit permission_callback "
    "of current_user_can('edit_theme_options') — administrator. The GET half returns the stored "
    "Google API key, which is the shape §H-7 calls a VDP-eligible BAC when a lower role can reach "
    "it; here it cannot."
)

BY_TARGET = {
    "photo-gallery": PHOTO_GALLERY,
    "ultimate-category-excluder": UCE,
    "custom-fonts": CUSTOM_FONTS,
    "easy-google-fonts": EGF,
}

ok = skipped = 0
for e in list(kb.load_findings()):
    t = e.get("target")
    if t not in BY_TARGET:
        continue
    if e.get("status") == "Confirmed":
        skipped += 1
        continue
    if kb.mark_manual_fp(t, e.get("file"), e.get("line"), BY_TARGET[t]) != "not_found":
        ok += 1

print(f"marked {ok} manual FP(s); kept {skipped} confirmed")
