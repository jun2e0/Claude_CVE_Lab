"""Close the mVDP round 20260827 (seed 5181094).

One dynamically-confirmed low-impact finding (stax-buddy-builder core/Notices.php:28);
all other 51 recon candidates were manually reviewed as false positives (see reasons).
Run: python scripts/_close_round_20260827_mvdp.py
"""
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, "scripts")
from rt import kb

# --- 1) The one dynamically-confirmed finding -------------------------------
CONFIRMED_ID = "422c823c53a9d3b5"  # stax-buddy-builder core/Notices.php:28
dyn = {
    "verdict": "confirmed",
    "method": "dynamic+escalation",
    "engine": "engine3",
    "privilege": "subscriber",
    "evidence": (
        "Activated stax-buddy-builder 1.9.1 (no Elementor needed). Logged in as subscriber uid=171, "
        "POST admin-ajax.php action=bpb_admin_notice_viewed&notice_id=rt_poc_key with NO nonce -> HTTP 200; "
        "wp user meta get 171 rt_poc_key = 1. Handler wp_ajax_bpb_admin_notice_viewed (core/Notices.php:18-20, "
        "registered unconditionally via Plugin::__construct->Notices::get_instance at core/Plugin.php:168, before "
        "the Elementor/BuddyPress gate) reaches update_user_meta(get_current_user_id(), $notice_id, 1) at line 35 "
        "with no check_ajax_referer and no current_user_can. CWE-862 + CWE-352."
    ),
    "escalation_attempted": (
        "Chained: value is pinned to 1 and target is always get_current_user_id() (self); only the meta KEY is "
        "attacker-controlled. No cross-user write, no arbitrary value => no privilege escalation in core WP "
        "(wp_capabilities=1 self-corrupts caps rather than granting; wp_user_level=1 is not elevation). Residual "
        "(speculative, env-dependent): could toggle a boolean self-flag another plugin reads from user_meta. "
        "No in-plugin escalation. Impact = self-scoped integrity, negligible."
    ),
    "impact": "low",
    "venue": "Patchstack std/mVDP + Wordfence OUT (non-sensitive object / no measurable CIA impact); WPScan formally IN but marginal.",
}
res = kb.apply_dynamic(CONFIRMED_ID, dyn, payload="")
print(f"[confirmed] apply_dynamic {CONFIRMED_ID} -> {res}")

# --- 2) Manual false positives (51) -----------------------------------------
# (target, file, line, reason)
FPS = [
    # gpsr-for-woocommerce: recon POI is a write-side serialize, not unserialize of input
    ("gpsr-for-woocommerce", "gpsr-for-woocommerce.php", 241, "POI FP: update_post_meta maybe_serializes on write; does not unserialize attacker input. Value is sanitize_text_field(wp_unslash($_POST))."),
    ("gpsr-for-woocommerce", "gpsr-for-woocommerce.php", 243, "POI FP: same as :241 — serialize-on-write, no unserialize of request input."),

    # service-booking-manager (surface 133) — all FP, re-verified in main loop.
    # BAC/authz: every mutating handler gates with current_user_can('edit_post',$post_id) after the mpwpb_admin_nonce
    #            (nonce is subscriber-obtainable but not the only gate). Subscriber lacks edit_post on admin-owned booking post.
    ("service-booking-manager", "Admin/MPWPB_Analytics_Dashboard.php", 71, "XSS FP: admin analytics markup escaped; admin-only screen."),
    ("service-booking-manager", "Admin/MPWPB_Native_Checkout_Settings.php", 69, "options_write FP: recon confirms guarded by capability + nonce."),
    ("service-booking-manager", "Admin/MPWPB_Reviews_Admin.php", 766, "BAC FP: handler gated by mpwpb_admin_nonce + edit_post capability."),
    ("service-booking-manager", "Admin/MPWPB_Staff_DashBoard.php", 30, "BAC FP: admin staff-dashboard handler gated by nonce + current_user_can('edit_post',$post_id)."),
    ("service-booking-manager", "Admin/MPWPB_Staff_DashBoard.php", 815, "BAC FP: gated by nonce + edit_post capability."),
    ("service-booking-manager", "Admin/MPWPB_Staff_DashBoard.php", 834, "privesc dataflow FP: wp_update_user $userdata has no role/capability field taken from request; role not attacker-controlled."),
    ("service-booking-manager", "Admin/MPWPB_Staff_Members.php", 485, "XSS FP: output esc_attr/esc_html'd."),
    ("service-booking-manager", "Admin/MPWPB_Staffs.php", 430, "XSS FP: output escaped."),
    ("service-booking-manager", "Admin/settings/Date_Time.php", 252, "XSS FP: settings output escaped."),
    ("service-booking-manager", "Admin/settings/Recurring_Booking.php", 15, "BAC FP: settings handler gated by nonce + edit_post on booking post."),
    ("service-booking-manager", "Admin/settings/Recurring_Booking.php", 18, "BAC FP: same handler, nonce + edit_post gate."),
    ("service-booking-manager", "Admin/settings/Tax_Settings.php", 102, "XSS FP: emits literal 'mActive'/'' ternary, not request input."),
    ("service-booking-manager", "Admin/settings/Waiting_List.php", 13, "BAC FP: settings handler gated by nonce + edit_post."),
    ("service-booking-manager", "Admin/settings/Waiting_List.php", 14, "BAC FP: same handler, nonce + edit_post gate."),
    ("service-booking-manager", "Admin/settings/Waiting_List.php", 16, "BAC FP: same handler, nonce + edit_post gate."),
    ("service-booking-manager", "Frontend/MPWPB_Ajax_File_Upload.php", 24, "BAC FP: constructor add_action registration line, not a sink."),
    ("service-booking-manager", "Frontend/MPWPB_Ajax_File_Upload.php", 25, "BAC FP: constructor add_action registration line, not a sink."),
    ("service-booking-manager", "Frontend/MPWPB_Ajax_File_Upload.php", 50, "BAC FP: handler starts with nonce check; upload path fully hardened (see :120)."),
    ("service-booking-manager", "Frontend/MPWPB_Ajax_File_Upload.php", 120, "file_upload FP: hardened — nonce + required booking-cart context + configured '_file'-field allowlist + extension whitelist(jpg/jpeg/png/pdf) + wp_check_filetype_and_ext + unique_filename_callback + rate limit."),
    ("service-booking-manager", "Frontend/MPWPB_Ajax_File_Upload.php", 136, "file_upload FP: same hardened handler as :120."),
    ("service-booking-manager", "Frontend/MPWPB_Native_Checkout.php", 27, "BAC FP: constructor/registration; no unguarded sink."),
    ("service-booking-manager", "Frontend/MPWPB_Native_Checkout.php", 32, "BAC FP: constructor/registration line."),
    ("service-booking-manager", "Frontend/MPWPB_Native_Checkout.php", 33, "BAC FP: constructor/registration line."),
    ("service-booking-manager", "Frontend/MPWPB_Native_Checkout.php", 711, "XSS FP: echo esc_html(sanitize_text_field(wp_unslash($_GET['mpwpb_error_msg']))) — escaped."),
    ("service-booking-manager", "Frontend/MPWPB_Staff_Booking.php", 16, "BAC FP: registration line; handler gated."),
    ("service-booking-manager", "Frontend/MPWPB_Static_Template.php", 198, "XSS FP: template output escaped."),
    ("service-booking-manager", "Frontend/MPWPB_Static_Template.php", 338, "XSS FP: template output escaped."),
    ("service-booking-manager", "Frontend/MPWPB_User_Dashboard.php", 23, "BAC FP: registration line."),
    ("service-booking-manager", "Frontend/MPWPB_User_Dashboard.php", 815, "BAC FP: user-dashboard handler operates on own bookings; nonce + ownership gate."),
    ("service-booking-manager", "Frontend/MPWPB_User_Dashboard.php", 1121, "auth_bypass FP: update_user_profile is nonce-gated and self-scoped (get_current_user_id); no cross-user."),
    ("service-booking-manager", "Frontend/MPWPB_User_Dashboard.php", 1127, "privesc dataflow FP: $userdata = {ID=get_current_user_id, first_name, last_name, user_email, [user_pass]} — NO role/capability from request. Self profile update only."),
    ("service-booking-manager", "Frontend/MPWPB_Wc_Checkout_Fields_Helper.php", 751, "file_upload FP: same hardened checkout-fields upload path (nonce + field allowlist + type check)."),
    ("service-booking-manager", "Frontend/MPWPB_Wc_Checkout_Fields_Helper.php", 767, "file_upload FP: same hardened path as :751."),
    ("service-booking-manager", "mp_global/MPWPB_Global_File_Load.php", 191, "XSS FP: output escaped; global loader."),

    # stax-buddy-builder: line 28 is CONFIRMED (handled above). Others FP.
    ("stax-buddy-builder", "core/Notices.php", 19, "BAC FP: add_action registration line for the confirmed handler (real finding recorded at :28)."),
    ("stax-buddy-builder", "core/Notices.php", 35, "POI FP: line 35 is update_user_meta(...) — no unserialize. (This is the sink of the confirmed missing-authz at :28, not a POI.)"),
    ("stax-buddy-builder", "core/Plugin.php", 740, "POI FP: maybe_unserialize path operates on plugin/BuddyPress-core data, not attacker request input."),

    # video-share-vod: confirmed finding is the shortcode at inc/shortcodes.php:1735 (NOT a recon candidate; report-only, static).
    #                  All recon candidates below are FP.
    ("video-share-vod", "inc/shortcodes.php", 429, "XSS FP: shortcode output esc_url/esc_attr'd; atts array_map('esc_attr')."),
    ("video-share-vod", "inc/shortcodes.php", 594, "XSS FP: escaped shortcode output."),
    ("video-share-vod", "inc/shortcodes.php", 610, "XSS FP: escaped shortcode output."),
    ("video-share-vod", "inc/shortcodes.php", 658, "XSS FP: escaped shortcode output."),
    ("video-share-vod", "video-share-vod.php", 338, "path_traversal FP: upload/file paths gated by is_user_logged_in + nonce + extension whitelist; name is md5(uniqid).ext."),
    ("video-share-vod", "video-share-vod.php", 988, "BAC FP: handler nonce/capability gated (admin path)."),
    ("video-share-vod", "video-share-vod.php", 1132, "BAC FP: handler nonce/capability gated (admin path)."),
    ("video-share-vod", "video-share-vod.php", 3711, "XSS FP: $wpdb->prepare/esc output; no unescaped request input to echo."),
]

moved = 0
skipped = []
for tgt, f, ln, reason in FPS:
    # Some file:line locations carry multiple candidate rows (e.g. sweep_review + axis_review
    # at the same line). mark_manual_fp moves one match per call, so loop until none remain.
    n = 0
    while True:
        r = kb.mark_manual_fp(tgt, f, int(ln), reason)
        if r == "moved":
            moved += 1
            n += 1
            continue
        break
    if n == 0:
        skipped.append((tgt, f, ln, r))
print(f"[fp] moved {moved} rows to failed/ ({len(FPS)} locations)")
for s in skipped:
    print("  [skip]", s)
