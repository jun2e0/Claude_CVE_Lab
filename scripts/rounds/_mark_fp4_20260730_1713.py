"""Fourth manual-FP batch — buddypress 14.5.2 (engine-1 read, all 42 candidates).

BuddyPress produced the round's second-largest candidate list and yielded nothing. Every class
was opened; the reasons below name the specific line that closes it, so the next round does not
re-read the same code.

Two engine bugs are worth carrying forward, both recorded on the findings themselves:
  * the LFI rule matches the TOKEN "include"/"require", so a REST query argument named 'include'
    and the English word "require" inside a translation string both score as file inclusion.
    That is 13 of the 42 here, and it also produced pretty-link's only high-confidence hit.
  * the SQLI rule scores $wpdb->get_results("...{$var}...") without following the builder that
    produced $var, so BuddyPress's standard prepare()/wp_parse_id_list() query assembly reads as
    injection.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

S = "buddypress"

INCLUDE_TOKEN = (
    "Not file inclusion. The rule matched the literal token 'include' where it is a REST/query "
    "ARGUMENT NAME - e.g. 'in' => $request->get_param('include') in the REST endpoints, "
    "'include' => $group_ids / $signup_ids in the admin list tables, and "
    "bp_has_activities( array( 'include' => $activity_id ) ) in the nouveau AJAX handler. No "
    "include/require statement is involved anywhere on these lines."
)

REQUIRE_IN_STRING = (
    "Not file inclusion. The rule matched the English word 'require' inside a TRANSLATION "
    "STRING: esc_html__( '%s require at least one option.', 'buddypress' ). The surrounding code "
    "counts field options and returns false; there is no include/require statement."
)

TEST_BOOTSTRAP = (
    "A real require_once, but it is cli/src/templates/bootstrap-buddypress.php - a PHPUnit "
    "bootstrap TEMPLATE used by the wp-cli scaffold, not code the plugin loads at runtime. The "
    "path comes from getenv('BP_TESTS_DIR'), an environment variable set by the test harness, "
    "not from any request."
)

SQL_BUILDER = (
    "BuddyPress's standard query assembly, not injection. Every fragment is escaped before it is "
    "concatenated: ID lists go through implode(',', wp_parse_id_list(...)) and string values "
    "through $wpdb->prepare('%s', $v) in get_where_sql(), and the delete path passes a "
    "$where_clauses['format'] array of %d/%s to $wpdb->delete(). Checked the builder rather than "
    "assuming it, because the concatenated-SQL shape is exactly where a real one would hide."
)

SQL_PREPARED = (
    "The statement on this line IS prepared - $wpdb->prepare( $sql, $group_id ) / "
    "$wpdb->prepare( \"... WHERE name = %s AND parent_id = 0\", $field_name ). The rule scored the "
    "get_col()/get_var() call rather than the prepare() that feeds it."
)

SQL_SIGNUP = (
    "class-bp-signup.php:392 runs $wpdb->get_col( $paged_signups_sql ), where that string is "
    "assembled above from prepared fragments and then passed through the documented "
    "'bp_members_signups_paged_query' filter. The base query is escaped; the filter is a "
    "third-party extension point, so a *different* plugin would have to introduce the flaw. Not a "
    "defect in BuddyPress."
)

CALL_USER_FUNC_ALLOWLIST = (
    "call_user_func( 'groups_' . $action . '_member', ... ) is immediately preceded by "
    "in_array( $action, array( 'demote', 'ban', 'unban' ), true ), so the callable name comes from "
    "a three-item allow-list with strict comparison. No arbitrary function is reachable."
)

CALL_USER_FUNC_LITERAL = (
    "call_user_func_array( 'user_can', array( $user_id, $capability, $args ) ) - the callable is "
    "the string literal 'user_can'. Only the ARGUMENTS vary. Nothing to inject."
)

EXTRACT_FIXED = (
    "extract( $args, EXTR_SKIP ) inside groups_create_group(). $args comes from bp_parse_args() "
    "against a fixed defaults array, EXTR_SKIP refuses to overwrite existing variables, and the "
    "function is called by plugin code rather than bound to a request handler. Flagged as a "
    "variable-variables shape, not as a reachable RCE."
)

PRIVESC_OWN_SETTINGS = (
    "Not privilege escalation. bp_settings_action_general() calls "
    "check_admin_referer('bp_settings_general') (bp-settings/actions/general.php:56) and then "
    "requires either is_super_admin() or wp_check_password($_POST['pwd'], ...) against the "
    "displayed user's current password. Crucially, $update_user is built as "
    "array( 'ID' => (int) $user_id ) and only ever gains 'user_pass' - there is NO role or "
    "capability key anywhere in it, so wp_update_user() cannot change a role here. This is a user "
    "editing their own email/password."
)

DELETE_INTERNAL = (
    "$wpdb->delete( table, $where, $where_format ) inside a protected/internal static helper "
    "(BP_Invitation::_delete, BP_Optout::delete, BP_Notifications_Notification::delete). The "
    "$where array and its typed $where_format are assembled by the calling API, not taken from a "
    "request, and $wpdb->delete() prepares the values itself."
)

OPTIONS_POLYFILL = (
    "bp-core/bp-core-wpabstraction.php:96 is a POLYFILL: the whole block is wrapped in "
    "if ( ! function_exists( 'update_blog_option' ) ) and its body is "
    "return update_option( $option_name, $value ); - it exists so single-site installs have the "
    "multisite function name. Both arguments come from the caller. There is no entry point here."
)

ECHO_INTERNAL = (
    "Output of plugin-generated markup, not of request data: printf() of a translated string, "
    "echo bp_get_group_type_directory_link() / bp_get_member_type_directory_link() (URL builders "
    "over registered type objects), echo bp_members_admin_format_xprofile_field_for_display() "
    "(the formatter that does the escaping), echo apply_filters() over a built <select>, and an "
    "admin-components URL closure over a fixed component list (carrying an explicit phpcs ignore, "
    "i.e. a reviewed decision)."
)

HEADER_INTERNAL = (
    "setcookie('bp-message', $message, ...) carries BuddyPress's own feedback string, and "
    "$response->header('X-WP-Total', $total_items) carries an integer row count. Neither value "
    "comes from the request, so there is nothing to inject into the header."
)

TRAVERSAL_INTERNAL = (
    "rename( $avatar->path, $full_avatar_path ) in the legacy-avatar re-crop path. Both operands "
    "are derived from an existing avatar attachment record and the plugin's own avatar directory "
    "via wp_basename(); no request parameter reaches the path."
)

FPS = [
    # --- LFI: the "include"/"require" token bug (13) -----------------------------
    ("bp-activity/classes/class-bp-rest-activity-endpoint.php", 130, INCLUDE_TOKEN),
    ("bp-activity/classes/class-bp-rest-activity-endpoint.php", 155, INCLUDE_TOKEN),
    ("bp-blogs/classes/class-bp-rest-blogs-endpoint.php", 95, INCLUDE_TOKEN),
    ("bp-groups/classes/class-bp-rest-groups-endpoint.php", 134, INCLUDE_TOKEN),
    ("bp-members/classes/class-bp-rest-members-endpoint.php", 111, INCLUDE_TOKEN),
    ("bp-members/classes/class-bp-rest-members-endpoint.php", 128, INCLUDE_TOKEN),
    ("bp-members/classes/class-bp-rest-signup-endpoint.php", 142, INCLUDE_TOKEN),
    ("bp-members/classes/class-bp-rest-signup-endpoint.php", 150, INCLUDE_TOKEN),
    ("bp-groups/bp-groups-admin.php", 742, INCLUDE_TOKEN),
    ("bp-groups/bp-groups-admin.php", 1329, INCLUDE_TOKEN),
    ("bp-members/classes/class-bp-signup.php", 825, INCLUDE_TOKEN),
    ("bp-members/classes/class-bp-signup.php", 928, INCLUDE_TOKEN),
    ("bp-activity/bp-activity-template.php", 352, INCLUDE_TOKEN),
    ("bp-templates/bp-legacy/buddypress-functions.php", 1061, INCLUDE_TOKEN),
    ("bp-templates/bp-nouveau/includes/activity/ajax.php", 590, INCLUDE_TOKEN),
    ("bp-xprofile/classes/class-bp-xprofile-field.php", 1222, REQUIRE_IN_STRING),
    ("bp-xprofile/classes/class-bp-xprofile-field.php", 1229, REQUIRE_IN_STRING),
    ("cli/src/templates/bootstrap-buddypress.php", 19, TEST_BOOTSTRAP),

    # --- SQLI (6) ----------------------------------------------------------------
    ("bp-friends/classes/class-bp-friends-friendship.php", 1036,
     "get_friendships_by_id() runs implode( ',', wp_parse_id_list( $friendship_ids ) ) before "
     "interpolating, so every element is an integer. This is the canonical safe IN() pattern."),
    ("bp-groups/bp-groups-functions.php", 2610, SQL_PREPARED),
    ("bp-xprofile/classes/class-bp-xprofile-field.php", 1034, SQL_PREPARED),
    ("bp-members/classes/class-bp-signup.php", 392, SQL_SIGNUP),
    ("bp-notifications/classes/class-bp-notifications-notification.php", 737, SQL_BUILDER),
    ("bp-notifications/classes/class-bp-notifications-notification.php", 1060, SQL_BUILDER),

    # --- RCE (3) -----------------------------------------------------------------
    ("bp-groups/classes/class-bp-rest-group-membership-endpoint.php", 401, CALL_USER_FUNC_ALLOWLIST),
    ("bp-core/bp-core-caps.php", 358, CALL_USER_FUNC_LITERAL),
    ("bp-groups/bp-groups-functions.php", 198, EXTRACT_FIXED),

    # --- privilege escalation (1) ------------------------------------------------
    ("bp-settings/actions/general.php", 187, PRIVESC_OWN_SETTINGS),

    # --- content deletion (3) ----------------------------------------------------
    ("bp-core/classes/class-bp-invitation.php", 354, DELETE_INTERNAL),
    ("bp-core/classes/class-bp-optout.php", 269, DELETE_INTERNAL),
    ("bp-notifications/classes/class-bp-notifications-notification.php", 286, DELETE_INTERNAL),

    # --- options write (1) -------------------------------------------------------
    ("bp-core/bp-core-wpabstraction.php", 96, OPTIONS_POLYFILL),

    # --- XSS (6) -----------------------------------------------------------------
    ("bp-activity/bp-activity-admin.php", 671, ECHO_INTERNAL),
    ("bp-core/admin/bp-core-admin-components.php", 214, ECHO_INTERNAL),
    ("bp-groups/bp-groups-template.php", 230, ECHO_INTERNAL),
    ("bp-members/bp-members-template.php", 2284, ECHO_INTERNAL),
    ("bp-members/classes/class-bp-members-admin.php", 2536, ECHO_INTERNAL),
    ("bp-xprofile/classes/class-bp-xprofile-field-type-datebox.php", 268, ECHO_INTERNAL),

    # --- header injection (2) ----------------------------------------------------
    ("bp-core/bp-core-functions.php", 1618, HEADER_INTERNAL),
    ("bp-core/bp-core-rest-api.php", 169, HEADER_INTERNAL),

    # --- path traversal (1) ------------------------------------------------------
    ("bp-core/bp-core-avatars.php", 2443, TRAVERSAL_INTERNAL),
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
