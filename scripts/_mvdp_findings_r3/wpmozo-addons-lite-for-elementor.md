# wpmozo-addons-lite-for-elementor v1.9.0 — CANDIDATE (subscriber option write, bounded)
## FINDING 1: missing-authz option write via save_options (subscriber+)
CLASS: BAC / missing-authz option write
Entry: admin/class-...-admin.php:275 save_options(); AJAX wp_ajax_wpmozo_ae_lite_panel_save_settings
 registered includes/class-...:194 (admin-only, no nopriv). Guard :277 = check_ajax_referer(...,'security',true) ONLY,
 NO current_user_can. Nonce created enqueue_scripts :182 on admin_enqueue_scripts UNCONDITIONALLY (no cap/hook_suffix gate)
 -> localized wpmozo_ae_lite_admin_ajax_object.ajax_nonce -> ANY subscriber loading wp-admin gets valid nonce.
Sink: $_POST['options'] name/value loop :281-287 -> update_option(WPMOZO..._OPTION, $plugin_option) :289 (sanitize_text_field k/v).
Impact BOUNDED: values sanitize_text_field (no HTML); NO unescaped echo of option values found anywhere (reads at admin :344/:1154,
 public :276 = widget-disable logic/version gate, none echoed). No eval/include flow. -> config tampering only (toggle widgets,
 corrupt version). CVSS ~4-5. mVDP: measurable-impact option write (MED - venue may rate low, no XSS/leak/RCE).
Confidence HIGH cap missing + subscriber-nonce; MED on mVDP eligibility.
## Cleared: category "upload" (:424) stores absint attachment ID via update_term_meta, nonce+current_user_can('manage_categories') (not file upload);
 nopriv handlers (get_testimonials :152, select2 :345/:391) wp_verify_nonce at top; metabox savers nonce+edit_posts; no raw $wpdb (no SQLi);
 widget renders no unescaped echo found (MED coverage - ~60 widgets not exhaustively read).
STATUS: hold for dynamic confirmation (subscriber nonce -> option write). Impact borderline for venue.

DYNAMIC (2026-08-24): CONFIRMED. Precondition Elementor active (addon normal use). Controls:
 baseline unauth http=400 (nopriv no handler); subscriber no-nonce http=403 '-1' (check_ajax_referer dies);
 subscriber+harvested-nonce http=200 'success' -> option gained attacker key rt_pwn_key=RT_PWNED_... (4th key added).
 Subscriber writes arbitrary keys/values into wpmozo-addons-for-elementor-option (e.g. wpmozo_inactive_widgets=disable all widgets site-wide).
CVE quick: not_found -> probably_new. Venue: Patchstack mVDP + WPScan IN (standard OUT 200<1000). CVSS ~5.4.
Chaining: option write -> config/availability tampering (disable all Elementor widgets site-wide); values sanitize_text_field, no unescaped echo -> no XSS/RCE chain.
STATUS: CONFIRMED, package PoC.
