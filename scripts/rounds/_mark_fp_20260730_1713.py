"""Manual FP verdicts from the 2026-07-30 50k-200k round (engine-1 read).

Only entries I actually traced to a guard are listed - an unread candidate stays
a candidate.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

PRETTY_LINK_ADMIN_REST = (
    "pretty-link registers every REST route with permission_callback => "
    "Router::permissionCheck, which is current_user_can(Page::capability()) and "
    "Page::CAPABILITY is manage_options. An administrator updating the plugin's own "
    "options is the feature, not a vulnerability."
)

FPS = [
    ("pretty-link", "src/Rest/Controllers/LinksController.php", 182,
     "Not an LFI. The rule matched the literal token 'include', but the line is an "
     "array KEY named 'include' in the search args: "
     "array_values(array_filter(array_map('intval', (array) $request->get_param('include')))). "
     "Every element is cast through intval and it never reaches include/require."),
    ("pretty-link", "src/Rest/Controllers/StripeController.php", 175, PRETTY_LINK_ADMIN_REST),
    ("pretty-link", "src/Rest/Controllers/LicenseController.php", 210, PRETTY_LINK_ADMIN_REST),
    ("pretty-link", "src/Stripe/ConnectAjax.php", 83,
     "handleUpdateCreds checks wp_verify_nonce('stripe-update-creds') AND "
     "current_user_can(Page::capability()) before reaching update_option('prli_options', ...). "
     "engine4 tagged the entry 'authed, no cap-guard' because the capability call sits in the "
     "caller, not on the line it scored."),
    ("pretty-link", "src/Onboarding/Wizard.php", 369,
     "Wizard::handleRequest gates on current_user_can(Page::capability()) and handlePost on "
     "wp_verify_nonce(self::NONCE_ACTION); markComplete() is only reachable through that POST. "
     "The plugin-install path (installMonsterInsights -> installPluginFromUrl) is called only "
     "from applyFeatureSelections inside the same gated POST - there is no AJAX exposure."),

    ("wp-google-map-plugin", "core/class.tabular.php", 818,
     "orderby is validated against $allowed_orderby with in_array(..., true) and falls back to "
     "$this->primary_col; order is forced to the literal 'DESC' or 'ASC'. This IS the patch for "
     "CVE-2026-2580 (time-based SQLi via orderby, affected <= 4.9.1) - 4.9.6 carries the fix."),
]

# wp-sweep: every destructive sink in the file sits behind the same two guards.
WP_SWEEP_REASON = (
    "wp-sweep exposes exactly two AJAX actions (wp_ajax_sweep_details, wp_ajax_sweep) and both "
    "reject on ! current_user_can('activate_plugins') (class-wpsweep.php:159 and :181); the REST "
    "controller uses the same capability (class-wpsweep-api.php:192). No nopriv registration "
    "exists anywhere in the plugin. Deleting revisions/orphans is the plugin's entire purpose, "
    "so an admin-gated wp_delete_post/$wpdb->delete is the feature. Flagged only because the new "
    "content_delete class scores delete sinks."
)
for line in (258, 261, 264, 267, 270, 273, 276, 279, 282, 285, 288, 291,
             335, 338, 341, 344, 348, 378):
    FPS.append(("wp-sweep", "inc/class-wpsweep.php", line, WP_SWEEP_REASON))

ok = miss = 0
for target, path, line, reason in FPS:
    r = kb.mark_manual_fp(target, path, line, reason)
    if r == "not_found":
        miss += 1
        print(f"  not_found: {target} {path}:{line}")
    else:
        ok += 1
print(f"marked {ok} manual FP(s); {miss} not found")
