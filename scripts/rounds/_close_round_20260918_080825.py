"""Close round 20260918_080825 (Wordfence mode, band 100-10000, seed 51820) reviewed candidates.

One reason per finding = what the engine-1 10-agent fan-out actually determined by reading the real
source. Run AFTER the manual read (the fan-out), never to make the gate green on unread rows.
All 43 recon candidates were resolved by the fan-out as scanner FPs or WPScan-only/out-of-scope classes.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

# (slug, file, line, reason)
ROWS = [
    # --- regallery (700 installs) ---
    ("regallery", "includes/gallery.php", 48,
     "REST /reacg/v1/gallery/(id)/images has permission_callback __return_true but is a public READ of "
     "published-gallery image metadata only (get_post_meta). Missing-Authorization WITHOUT consequential "
     "CIA impact = out of Wordfence scope (WPScan-only). Fan-out confirmed no write/sensitive read at unauth."),
    ("regallery", "includes/gallery.php", 50,
     "REST /reacg/v1/templates permission_callback __return_true discloses only id+title of gallery CPTs = "
     "info disclosure, out of Wordfence scope. No consequential CIA."),
    ("regallery", "includes/gallery.php", 1109,
     "reacg_save_gallery is nonce-only (no capability check); a Subscriber holding REACG_NONCE can create an "
     "empty reacg CPT / set images_ids meta - non-consequential Missing-Authorization (no mass or sensitive "
     "record change, options writes go through the privileged REACG_Options::set). Out of Wordfence scope."),
    ("regallery", "includes/gallery.php", 535,
     "No attacker-controlled unserialize reachable at unauth/Subscriber; the deserialize sink operates on "
     "internal/admin-gated data and there is no usable POI gadget. Not an in-scope Wordfence class."),

    # --- aitoel-html-importer (900 installs) ---
    ("aitoel-html-importer", "includes/class-converter.php", 334,
     "SSRF class is out of Wordfence scope (WPScan-only). Handler is behind check_ajax_referer + "
     "edit_posts/manage_options (mid-level/admin), not unauth-reachable."),
    ("aitoel-html-importer", "includes/class-converter.php", 4295,
     "SSRF class is out of Wordfence scope (WPScan-only). Handler is behind check_ajax_referer + "
     "edit_posts/manage_options (mid-level/admin), not unauth-reachable."),
    ("aitoel-html-importer", "includes/class-converter.php", 242,
     "LFI candidate is auth-gated (edit_posts+) and does not reach RCE or arbitrary file read; plain "
     "LFI/traversal is in scope only >=50,000 installs for Standard tier, so out of scope this band."),

    # --- godam (100 installs -> only UNAUTH Critical is in scope; Subscriber 'High' is OUT) ---
    ("godam", "admin/godam-transcoder-functions.php", 615,
     "update_option sink behind manage_options / the server-shared transcoder api_key; no unauthenticated "
     "attacker-chosen option write. Out of scope."),
    ("godam", "admin/godam-transcoder-functions.php", 619,
     "update_option sink behind manage_options / server-shared api_key; no unauth attacker-chosen option write."),
    ("godam", "admin/godam-transcoder-functions.php", 624,
     "update_option sink behind manage_options / server-shared api_key; no unauth attacker-chosen option write."),
    ("godam", "admin/class-rtgodam-transcoder-admin.php", 837,
     "update_option sink on an admin (manage_options) transcoder settings path; not unauth-reachable."),
    ("godam", "inc/classes/rest-api/class-video-migration.php", 110,
     "Video-migration option write is behind manage_options; carries no unauth attacker-chosen name/value."),
    ("godam", "inc/classes/rest-api/class-video-migration.php", 225,
     "Video-migration option write is behind manage_options; not unauth-reachable."),
    ("godam", "inc/classes/rest-api/class-video-migration.php", 257,
     "Video-migration option write is behind manage_options; not unauth-reachable."),
    ("godam", "inc/classes/rest-api/class-video-migration.php", 417,
     "Video-migration option write is behind manage_options; not unauth-reachable."),
    ("godam", "inc/classes/rest-api/class-settings.php", 348,
     "Settings update_option requires manage_options (settings verify/update permission); not unauth-reachable."),
    ("godam", "admin/class-rtgodam-transcoder-admin.php", 48,
     "Authenticated admin transcoder handler (manage_options); godam has 100 installs so the Subscriber 'High' "
     "version is out of scope (only UNAUTH Critical is in scope <500), and it is not unauth-reachable."),
    ("godam", "admin/class-rtgodam-transcoder-admin.php", 49,
     "Authenticated admin transcoder handler (manage_options); not unauth-reachable, Subscriber 'High' OUT (<500)."),
    ("godam", "inc/classes/class-media-library-ajax.php", 50,
     "Media-library AJAX gated by upload_files/edit_posts (Author+); not unauth-reachable and Subscriber 'High' "
     "OUT at 100 installs."),
    ("godam", "inc/classes/ninja-forms/class-ninja-forms-field-godam-recorder.php", 148,
     "Unauth recorder-upload field, but the file is passed through wp_handle_upload() with test_type ON, which "
     "validates real MIME/extension against get_allowed_mime_types and blocks executable/HTML extensions -> "
     "limited/safe-filetype upload, not Arbitrary-Upload-to-RCE. Out of Wordfence scope; no consequential CIA."),
    ("godam", "inc/classes/ninja-forms/class-ninja-forms-field-godam-recorder.php", 149,
     "Unauth recorder-upload field; wp_handle_upload (test_type on) blocks executable extensions -> safe-filetype "
     "upload, out of Wordfence scope. Missing-Auth without consequential CIA."),
    ("godam", "inc/classes/ninja-forms/class-ninja-forms-field-godam-recorder.php", 405,
     "Recorder upload routed through wp_handle_upload with test_type ON; attacker cannot land an executable "
     "extension -> limited/safe-filetype upload, out of scope."),
    ("godam", "inc/classes/ninja-forms/class-ninja-forms-field-godam-recorder.php", 471,
     "Recorder upload routed through wp_handle_upload with test_type ON; no attacker-controlled executable "
     "extension -> limited/safe-filetype upload, out of scope."),
    ("godam", "inc/classes/fluentforms/fields/class-recorder-field.php", 57,
     "Unauth recorder-upload field; validate_file() extension regex is weak but wp_handle_upload (test_type on) "
     "is the enforcing gate and blocks executable/HTML types. Limited/safe-filetype upload, out of scope."),
    ("godam", "inc/classes/fluentforms/fields/class-recorder-field.php", 58,
     "Unauth recorder-upload field; wp_handle_upload (test_type on) enforces allowed MIME/extension. "
     "Limited/safe-filetype upload, out of scope; no consequential CIA."),
    ("godam", "inc/classes/fluentforms/fields/class-recorder-field.php", 540,
     "Recorder upload_file_to_temp routed through wp_handle_upload with test_type ON; no executable extension "
     "reachable -> limited/safe-filetype upload, out of scope."),
    ("godam", "inc/classes/rest-api/class-media-library.php", 2389,
     "Media-library upload behind current_user_can('upload_files')/('edit_posts') (Author+); not unauth-reachable "
     "and routed through wp_handle_upload. Out of scope for this <500 band."),
    ("godam", "inc/classes/rest-api/class-media-library.php", 1782,
     "Delete route gated by edit_posts/upload_files; content-deletion class is out of Wordfence scope regardless."),
    ("godam", "inc/classes/rest-api/class-addon-toggle.php", 119,
     "Addon toggle/install behind install_plugins capability (admin); not unauth-reachable."),
    ("godam", "inc/classes/rest-api/class-analytics.php", 758,
     "SSRF / data-forwarding to the external GoDAM microservice = out of Wordfence scope (WPScan-only)."),
    ("godam", "inc/templates/video-embed.php", 57,
     "video-embed.php request params are sanitize_text_field/sanitize_hex_color/absint and the src renders via "
     "esc_url; no unauth stored-XSS sink (at most reflected, which is out of scope)."),
    ("godam", "inc/classes/rest-api/class-dynamic-gallery.php", 184,
     "dynamic-gallery viewRatio/author cast with (string) only, reflected into a CSS class attribute -> at most "
     "reflected XSS (out of Wordfence scope); WP_Query handles the query args safely. No stored XSS."),
    ("godam", "inc/classes/rest-api/class-dynamic-shortcode.php", 175,
     "dynamic-shortcode renders PUBLISHED video attachments selected by absint id via esc_url; no unauth "
     "attacker-controlled unescaped sink. Not an in-scope stored XSS."),

    # --- auto-post-io (200 installs) ---
    ("auto-post-io", "includes/api/endpoints/unpublish.php", 64,
     "unpublish deletes a post by id only AFTER the 128-bit CSPRNG API-token check (verify_token); "
     "content-deletion class is out of Wordfence scope and the path is token-gated (not unauth)."),

    # --- wpc-variation-duplicator (400 installs -> only UNAUTH Critical in scope) ---
    ("wpc-variation-duplicator", "includes/class-backend.php", 29,
     "wpcvd_duplicate is wp_ajax_ (login required) with a nonce printed only on the product-edit screen; it "
     "creates a product variation (not sensitive/consequential). Not unauth-reachable; Subscriber 'High' OUT (<500)."),
    ("wpc-variation-duplicator", "includes/wpc-core/class-wpc-kit.php", 52,
     "kit activate/deactivate behind current_user_can('manage_options') submenu + WP core activate-plugin nonce; "
     "admin-gated, not unauth-reachable."),

    # --- currency-per-product-for-woocommerce (2000 installs) ---
    ("currency-per-product-for-woocommerce", "includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php", 230,
     "Opt-in tracking option write is admin-gated; no unauth/subscriber attacker-chosen option write. Also a POI "
     "writer with no usable gadget in the plugin/vendor tree = out of Wordfence scope."),
    ("currency-per-product-for-woocommerce", "includes/functions/class-functions.php", 237,
     "PHP-Object-Injection writer sink with no usable gadget in the plugin/vendor tree and reachable only behind "
     "manage_options/manage_woocommerce; POI-without-gadget is out of Wordfence scope."),
    ("currency-per-product-for-woocommerce", "includes/functions/class-functions.php", 262,
     "POI writer sink, no usable gadget, reachable only behind manage_options/manage_woocommerce. Out of scope."),
    ("currency-per-product-for-woocommerce", "includes/admin/class-product.php", 177,
     "POI writer on the product metabox save path (edit_product = shop_manager/admin/editor); no usable gadget "
     "and not unauth/subscriber-reachable. POI-without-gadget = out of Wordfence scope."),

    # --- marqueex (700 installs) ---
    ("marqueex", "includes/Core/Settings.php", 131,
     "POI writer without a usable gadget; reachable only via the update_settings REST route which enforces "
     "current_user_can('manage_options'). Out of scope and not unauth/subscriber-reachable."),
    ("marqueex", "includes/Core/Settings.php", 365,
     "update_settings performs an arbitrary-key merge into the marqueex_settings option, but its "
     "permission_callback enforces current_user_can('manage_options') - admin-only, not unauth/subscriber/customer."),
]

counts = {}
for slug, f, ln, reason in ROWS:
    res = kb.mark_manual_fp(slug, f, ln, reason)
    counts[res] = counts.get(res, 0) + 1
    if res not in ("moved", "linked"):
        print(f"  [{res}] {slug} {f}:{ln}")
print("closed:", counts, f"(of {len(ROWS)} rows)")
