import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, "scripts")
from rt import kb

# block-options :97 update_option is the persist step of the CONFIRMED Contributor SSRF flow (create_connection)
print("blockopts97 ->", kb.apply_dynamic("4b79ba05d5dc78c6", {
    "verdict":"confirmed","engine":"manual",
    "evidence":"update_option persisting the attacker-supplied connection in add_connection(); same create_connection flow as confirmed SSRF finding 5b5ba2b16855f2fa (Contributor+ read-SSRF).",
    "escalation_attempted": True, "chain":"see block-options ssrf finding 5b5ba2b16855f2fa"}))

BPS_ADMIN = ("Reached only through the bps_form CPT edit screen / its wp_ajax_bps_template_options handler; the bps_form "
    "custom capabilities (edit_bps_forms etc.) are granted ONLY to 'administrator' (bps-start.php $form_caps), and the "
    "nonce 'bps-ajax-nonce' is localized only on that admin screen. Admin-only -> an administrator already has code "
    "execution (plugin install); below submission bar.")
BWS = ("BestWebSoft shared bws_menu framework: wp_remote_post target is the hardcoded bestwebsoft.com license host "
    "(not user-controlled); maybe_unserialize is applied to the vendor RESPONSE (needs MITM); feedback/deactivation "
    "AJAX are authed + nonce admin forms. Not exploitable.")
MC_ADMIN = ("Reached only from the fca_eoi opt-in editor save handler / the Subscribers admin page "
    "(add_submenu_page ... 'manage_options'); admin-context. Admin already has DB/file/code access; below bar.")

FPS = [
    # bp-profile-search
    ("bp-profile-search","bps-template.php",38,BPS_ADMIN),
    ("bp-profile-search","bps-template.php",44,BPS_ADMIN),
    ("bp-profile-search","bps-template.php",49,BPS_ADMIN),
    ("bp-profile-search","bps-template.php",56,BPS_ADMIN),
    ("bp-profile-search","bps-admin.php",88,BPS_ADMIN),
    ("bp-profile-search","bps-admin.php",196,BPS_ADMIN),
    ("bp-profile-search","bps-admin.php",203,BPS_ADMIN),
    ("bp-profile-search","bps-request.php",27,
     "setcookie(name, http_build_query($_REQUEST), ...) -> both http_build_query and setcookie URL-encode the value, "
     "so no CR/LF header injection; cookie name is a fixed filtered constant. FP."),
    ("bp-profile-search","bps-request.php",79,
     "bps_print($request) runs only inside `if (bps_debug())` and prints into an HTML comment; bps_debug() is gated by "
     "the 'bps_debug' cookie which the visitor sets on themselves (?bps_debug=1) -> self-XSS only, not cross-user. FP."),
    ("bp-profile-search","bps-start.php",73,
     "maybe_unserialize($meta['bps_options'][0]) reads post meta set only via the admin bps_form editor "
     "(administrator-only caps); not attacker-controlled. FP."),
    # pagination (bws_menu vendor)
    ("pagination","bws_menu/class-bws-settings.php",1433,BWS),
    ("pagination","bws_menu/class-bws-settings.php",1444,BWS),
    ("pagination","bws_menu/class-bws-settings.php",1466,BWS),
    ("pagination","bws_menu/bws_menu.php",149,BWS),
    ("pagination","bws_menu/deactivation-form.php",400,BWS),
    ("pagination","bws_menu/deactivation-form.php",411,BWS),
    ("pagination","bws_menu/deactivation-form.php",433,BWS),
    # mailchimp-wp
    ("mailchimp-wp","includes/eoi-subscribers.php",348,
     "SQLi via sanitize_text_field($_POST['search_text']) in the LIKE clause, but fca_eoi_subscribers_page() is "
     "add_submenu_page(..., 'manage_options', ...) -> admin-only. Admin already has full DB access. Below bar."),
    ("mailchimp-wp","includes/eoi-post-types.php",1595,MC_ADMIN),
    ("mailchimp-wp","includes/eoi-post-types.php",1736,MC_ADMIN),
    ("mailchimp-wp","includes/eoi-post-types.php",1737,MC_ADMIN),
    ("mailchimp-wp","includes/eoi-post-types.php",2455,MC_ADMIN),
    ("mailchimp-wp","includes/eoi-functions.php",103,MC_ADMIN),
    ("mailchimp-wp","includes/eoi-functions.php",372,MC_ADMIN),
    ("mailchimp-wp","includes/eoi-post-types.php",2084,
     "call_user_func($provider.'_add_user', ...): $provider comes from the target post's fca_eoi meta (admin-configured), "
     "NOT from $_POST, and the '_add_user' suffix constrains the call to known provider functions -> no arbitrary RCE. "
     "The unauth ajax_subscribe entry is the legitimate list-subscribe flow. FP."),
    ("mailchimp-wp","includes/eoi-post-types.php",54,
     "unauth ajax_subscribe: public nonce gates the normal opt-in subscribe; reaches provider_add_user with the "
     "admin-configured provider and forwards $_POST subscriber data to the provider API (hardcoded host). No "
     "attacker-controlled dangerous sink at the unauth level. FP."),
    # wpmbytplayer
    ("wpmbytplayer","mbYTPlayer.php",529,
     "wp_ajax_mbytp_activate has no cap/nonce so any subscriber can call mbYTPlayer_activate, but it only sets the "
     "boolean option 'mbYTPlayer_is_active' ($_POST['activate']==1?true:false) -> value coerced to bool, no injection, "
     "trivial impact (toggle plugin active flag). Genuine missing-auth but below submission bar."),
    ("wpmbytplayer","mbYTPlayer.php",533,
     "Same handler as :529 -- the update_option('mbYTPlayer_is_active', bool). Trivial boolean toggle, below bar. FP."),
    # block-options dismiss notice
    ("block-options","includes/notices/class-editorskit-support-notice.php",20,
     "dismiss_editorskit_support_notice just sets an option flag to hide a support notice. Benign. FP."),
    # wpa-seo-auto-linker
    ("wpa-seo-auto-linker","wpa-seo-auto-linker.php",378,
     "update_option in handle_options, which is add_options_page(..., 'manage_options', ...) + check_admin_referer("
     "'wpa-seo-auto-linker'). Admin settings save. FP."),
    # simple-css-for-widgets
    ("simple-css-for-widgets","simplecsswidgets.php",45,
     "th_widget_css_expand_control runs on sidebar_admin_setup (is_admin, edit_theme_options -> admin/editor); the "
     "widget CSS-class management flow. Not low-privilege. FP."),
    ("simple-css-for-widgets","simplecsswidgets.php",107,
     "th_widget_css_widget_update_callback on the widget_update_callback filter (admin widget save, edit_theme_options). FP."),
]
for t,f,ln,r in FPS:
    print(f"{kb.mark_manual_fp(t,f,ln,r):10} {t} {f}:{ln}")
