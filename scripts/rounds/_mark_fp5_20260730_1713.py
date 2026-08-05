"""Fifth manual-FP batch — webappick-product-feed-for-woocommerce 6.6.44 (engine-1 read, all 31).

Feed plugins are a good hunting ground for the H-7-0 file classes (arbitrary file write/delete,
file download), and this one does have every one of those sinks. It closes on ACCESS: the entire
admin surface sits behind manage_woocommerce, i.e. CVSS PR:H, which is out of scope at every
venue we submit to. That was checked handler by handler rather than assumed from the plugin type.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

S = "webappick-product-feed-for-woocommerce"

ADMIN_ONLY = (
    "Reachable only with manage_woocommerce (PR:H). Entry points enumerated for this release: "
    "every wp_ajax_ handler (save_feed_file, make_batch_feed, make_per_batch_feed, "
    "update_feed_status, get_ssh2_status, clear_cache_data) opens with check_ajax_referer("
    "'wpf_feed_nonce') followed by ! current_user_can('manage_woocommerce') -> 403; both "
    "admin_post_ handlers (wf_download_feed, wf_download_feed_log, V5/Common/DownloadFiles.php:18-21) "
    "do the same with their own nonces; and the REST controllers use "
    "RestController::get_item_permissions_check (V5/API/RestController.php:109), which requires "
    "is_user_logged_in() AND (manage_woocommerce OR manage_options). The only wp_ajax_nopriv_ "
    "registrations in the tree are COMMENTED OUT (includes/Tracker/Facebook/Pixel.php:37, "
    "includes/Tracker/Google/Remarketing.php:45). Shop Manager / Administrator is PR:H, which "
    "Wordfence excludes outright and Patchstack's form cannot even accept."
)

SAVEFILE = (
    "FileSystem::saveFile() / WooFeedSaveFile::saveFile() - the unlink() is a delete-before-"
    "overwrite inside the writer, and both $path and $file are built from the feed configuration, "
    "not from a request parameter. " + ADMIN_ONLY
)

OWN_OPTION = (
    "maybe_unserialize() over the plugin's OWN option (wf_config<feed> / wf_feed_<feed>, written "
    "by the plugin's admin screens) or over a WooCommerce meta value. No attacker-supplied "
    "serialized string reaches unserialize(). " + ADMIN_ONLY
)

DOWNLOAD = (
    "V5/Common/DownloadFiles.php - download_log() and download_feed() each begin with "
    "! current_user_can('manage_woocommerce') -> wp_die(403) and then verify their own nonce "
    "('wpf-log-download' / 'wpf-download-feed'). They are hooked to admin_post_wf_download_feed_log "
    "and admin_post_wf_download_feed, with NO admin_post_nopriv_ twin, so a logged-out request "
    "never reaches them."
)

FPS = [
    ("admin/class-woo-feed-category-list.php", 170, ADMIN_ONLY),
    ("admin/class-woo-feed-admin.php", 297, OWN_OPTION),
    ("admin/partials/woo-feed-category-mapping.php", 23, OWN_OPTION),
    ("includes/helper.php", 1107, OWN_OPTION),
    ("includes/helper.php", 1545, OWN_OPTION),
    ("includes/helper.php", 3205, OWN_OPTION),
    ("includes/helper.php", 5699, OWN_OPTION),
    ("woo-feed.php", 292, OWN_OPTION),
    ("woo-feed.php", 367, OWN_OPTION),
    ("woo-feed.php", 457, OWN_OPTION),
    ("woo-feed.php", 812, OWN_OPTION),

    ("V5/Utility/FileSystem.php", 66, SAVEFILE),
    ("V5/Utility/FileSystem.php", 68, SAVEFILE),
    ("includes/classes/class-woo-feed-savefile.php", 138, SAVEFILE),
    ("includes/classes/class-woo-feed-savefile.php", 140, SAVEFILE),

    ("V5/Common/DownloadFiles.php", 56, DOWNLOAD),
    ("V5/Common/DownloadFiles.php", 86, DOWNLOAD),

    ("V5/Helper/FeedHelper.php", 995, ADMIN_ONLY),
    ("V5/Helper/FeedHelper.php", 1026, ADMIN_ONLY),

    ("V5/Output/WPOptions.php", 109, ADMIN_ONLY),
    ("admin/class-woo-feed-option-list.php", 321, ADMIN_ONLY),
    ("includes/helper.php", 1541, ADMIN_ONLY),
    ("includes/helper.php", 1554, ADMIN_ONLY),
    ("includes/helper.php", 3216, ADMIN_ONLY),
    ("includes/helper.php", 3241, ADMIN_ONLY),
    ("woo-feed.php", 666, ADMIN_ONLY),

    ("includes/helper.php", 5725, ADMIN_ONLY),
    ("admin/partials/woo-feed-category-mapping.php", 41, ADMIN_ONLY),
    ("includes/action-handler.php", 139, ADMIN_ONLY),
]

ok = miss = 0
for path, line, reason in FPS:
    r = kb.mark_manual_fp(S, path, line, reason)
    if r == "not_found":
        miss += 1
        print(f"  not_found: {S} {path}:{line}")
    else:
        ok += 1
print(f"marked {ok} manual FP(s); {miss} not found")
