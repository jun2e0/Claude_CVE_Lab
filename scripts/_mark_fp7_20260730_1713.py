"""Seventh manual-FP batch — wp-google-map-plugin 4.9.6, the 20 candidates left after the two
confirmed findings (engine-1 read).

The two real defects in this plugin were NOT in this candidate list - they were found by reading.
Everything the scanners did flag closes below, and the reasons are written so the next round is
not re-reading the same file.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

S = "wp-google-map-plugin"

XXE_DEAD = (
    "The simplexml_load_file( $_FILES[$filename]['tmp_name'] ) at core/class.importer.php:161 sits "
    "in the 'xml' == $action branch of WPGMP_Importer::import(). That method is called from exactly "
    "two places in the whole plugin - modules/location/model.location.php:618 and :802 - and BOTH "
    "pass the literal 'csv'. The xml/xls/json branches are unreachable dead code in 4.9.6, so there "
    "is no entry point to the XML parser at all. (Even if reached, libxml has had external-entity "
    "loading off by default since 2.9 and the call passes no LIBXML_NOENT.)"
)

MAP_ROW_UNSERIALIZE = (
    "maybe_unserialize() over the plugin's own map/location DB rows and options "
    "(map_street_view_setting, map_all_control, style_google_map, map_locations, ...). These "
    "columns are written by the plugin's admin map editor, which is behind the plugin's admin menu "
    "(manage_options). No request-supplied serialized string reaches unserialize()."
)

VENDOR_BODY = (
    "core/class.initiate-core.php:196 unserializes the VENDOR's HTTP response body "
    "( (array) maybe_unserialize( $response['body'] ) after wp_remote_post to flippercode.com ), "
    "not attacker input. Reaching it as an attacker would require MITM or vendor compromise, "
    "neither of which is demonstrated, so no object injection is claimed. NOTE: the same line is "
    "the second half of confirmed finding 8ea774b89591e0a7 - it is dereferenced BEFORE "
    "is_wp_error(), which is reported there as a Subscriber-forced fatal. Recorded here only so "
    "the deserialize candidate is not left dangling."
)

IMPORT_FLOW = (
    "modules/location/model.location.php - the CSV import/cancel flow (wpgmp_current_csv option, "
    "the unlink() of the uploaded temp file, and the option writes around it). Reachable only "
    "through the plugin's admin screens, which add_menu_page() gates on manage_options. It is NOT "
    "reachable through the wpgmp_ajax_call gadget that produced this round's confirmed LFI: "
    "Flippercode_Core_Controller::do_action() dispatches $_POST['operation'] onto the model object, "
    "but wpgmp_ajax_call has already consumed that same parameter to select wpgmp_processor. "
    "Measured, not assumed - operation=delete returns HTTP 500 rather than performing a delete."
)

DEBUG_MODE = (
    "wp-google-map-plugin.php:430 is inside wpgmp_enable_debug_mode(), which rejects on a missing "
    "or invalid 'fc-call-nonce' AND on ! current_user_can('manage_options') before reaching the "
    "update_option. (Verified dynamically this round: an unauthenticated call returns "
    "{\"error\":true,\"error_msg\":\"You are not allowed to perform actions.\"}.)"
)

EXTRAFIELDS = (
    "wp-google-map-plugin.php:1345 is WPGMP_Google_Maps_Lite::wpgmp_set_extrafields(), which "
    "aggregates existing location_extrafields values already in the database into "
    "wpgmp_settings['wpgmp_extrafield_val'] and only runs when that key is absent. No request data "
    "enters it; it is called from the activation routine."
)

SETTINGS_MODEL = (
    "modules/settings/model.settings.php:112 - the settings model's save path, reached from the "
    "plugin's settings screen, which add_menu_page() gates on manage_options. Same reachability "
    "argument as the import flow above: the wpgmp_ajax_call gadget cannot dispatch model methods."
)

TABULAR_SQL = (
    "core/class.tabular.php:833 is the DEFAULT branch: $query_to_run = $query . ' ORDER BY "
    "{$this->primary_col} DESC', where primary_col is a class property, not request data. The "
    "sibling branch at :818 (the one with $_GET['orderby']) validates against $allowed_orderby with "
    "in_array(..., true) and forces $order to the literal 'DESC'/'ASC' - that IS the patch for "
    "CVE-2026-2580, present in 4.9.6."
)

VENDOR_URL = (
    "wp-google-map-plugin.php:305 posts to the string literal "
    "'https://weplugins.com/wp-json/weplugins/v1/plugin-deactivate'. The destination is not "
    "influenced by the request, so it is not SSRF. (Separately noted in the round report: the "
    "nopriv registration for this action points at wpgmp_submit_uninstall_reason_action, a method "
    "that does not exist, so an unauthenticated call fatals - an error condition, not a takeover.)"
)

FPS = [
    ("core/class.importer.php", 161, XXE_DEAD),
    ("core/class.initiate-core.php", 196, VENDOR_BODY),
    ("modules/map/model.map.php", 445, MAP_ROW_UNSERIALIZE),
    ("modules/map/views/form.php", 36, MAP_ROW_UNSERIALIZE),
    ("modules/map/views/form.php", 40, MAP_ROW_UNSERIALIZE),
    ("modules/map/views/form.php", 44, MAP_ROW_UNSERIALIZE),
    ("modules/map/views/form.php", 48, MAP_ROW_UNSERIALIZE),
    ("modules/location/model.location.php", 131, IMPORT_FLOW),
    ("modules/location/model.location.php", 274, IMPORT_FLOW),
    ("modules/location/model.location.php", 348, IMPORT_FLOW),
    ("modules/location/model.location.php", 530, IMPORT_FLOW),
    ("modules/location/model.location.php", 747, IMPORT_FLOW),
    ("modules/location/model.location.php", 753, IMPORT_FLOW),
    ("modules/location/model.location.php", 856, IMPORT_FLOW),
    ("modules/location/model.location.php", 858, IMPORT_FLOW),
    ("modules/settings/model.settings.php", 112, SETTINGS_MODEL),
    ("wp-google-map-plugin.php", 430, DEBUG_MODE),
    ("wp-google-map-plugin.php", 1345, EXTRAFIELDS),
    ("core/class.tabular.php", 833, TABULAR_SQL),
    ("wp-google-map-plugin.php", 305, VENDOR_URL),
]

ok = 0
for path, line, reason in FPS:
    while True:
        r = kb.mark_manual_fp(S, path, line, reason)
        if r == "not_found":
            break
        ok += 1
print(f"marked {ok} manual FP(s)")
