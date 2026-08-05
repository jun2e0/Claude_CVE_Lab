"""Record the confirmed wp-remote-users-sync 2.1.5 unauthenticated-log-destruction finding."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

RATIONALE = (
    "Wprus_Logger::__construct registers two AJAX actions side by side "
    "(inc/class-wprus-logger.php:29-30):\n"
    "    add_action( 'wp_ajax_wprus_refresh_logs', array( $this, 'refresh_logs_async' ), 10, 0 );\n"
    "    add_action( 'wp_ajax_wprus_clear_logs',   array( $this, 'clear_logs_async'   ), 10, 0 );\n"
    "clear_logs_async() (:167) is four lines long and contains no nonce check and no "
    "current_user_can() - it goes straight to $wpdb->query(\"TRUNCATE TABLE $table;\"). Neither does "
    "any caller: the registration is unconditional once Wprus_Settings::validate() passes, which "
    "only requires the encryption keys an administrator must set before the plugin does anything "
    "at all. So every logged-in user, Subscriber included, can destroy the plugin's entire sync "
    "audit log. The paired read handler refresh_logs_async is ALSO unguarded at the handler level "
    "but no longer returns log content, which is the 2023 fix - see the CVE note."
)

vf = kb.VerifiedFinding(
    plugin="wp-remote-users-sync",
    version="2.1.5",
    file="inc/class-wprus-logger.php",
    line=167,
    vuln_class="broken_access_control",
    sink="$wpdb->query (TRUNCATE)",
    code='public function clear_logs_async() { global $wpdb; $table = Wprus::get_table( \'wprus_logs\' ); '
         '$wpdb->query( "TRUNCATE TABLE $table;" ); }',
    engines=["engine7", "engine1", "engine3"],
    agreement=2,
    guards=["nonce:NONE", "capability:NONE"],
    verdict="confirmed",
    confidence=0.95,
    rationale=RATIONALE,
    severity_hint="medium",
    diff="  public function clear_logs_async() {\n"
         "+     if ( ! current_user_can( 'manage_options' ) ) { wp_send_json_error( '', 403 ); }\n"
         "+     check_ajax_referer( 'wprus_logs_nonce', 'nonce' );\n"
         "      global $wpdb;\n"
         "      $wpdb->query( \"TRUNCATE TABLE $table;\" );\n"
         "  }\n"
         "  // and the same pair on refresh_logs_async, whose handler is still unguarded even though\n"
         "  // its output was hardened in the 2023 fix",
    verification=[
        {"method": "engine7_axes",
         "detail": "nonce axis flagged it [NO-GUARD | HIGH] with a direct SQL write - the first "
                   "finding this project has had raised by an axis running inside the pipeline "
                   "rather than a script run by hand."},
        {"method": "manual-review",
         "detail": "handler is 4 lines with no guard; registration at :29-30 is unconditional once "
                   "Wprus_Settings::validate() passes (encryption keys set - the plugin's mandatory "
                   "first configuration, not a special one)."},
        {"method": "dynamic",
         "detail": "Three actors against admin-ajax.php with 6 seeded rows: bogus action with no "
                   "session -> HTTP 400; action=wprus_clear_logs with NO session -> HTTP 400 (so "
                   "it is not nopriv, which isolates the defect to the missing capability check); "
                   "SUBSCRIBER (manage_options=no) -> HTTP 200 and the row count went 6 -> 0. "
                   "Judged on persisted state."},
        {"method": "escalation",
         "detail": "Does NOT extend. The genuinely sensitive siblings are all nonce-gated: "
                   "wprus_export_users, wprus_import_users and wprus_get_usernames each call "
                   "wp_verify_nonce('wprus_import_export_nonce') before doing anything "
                   "(inc/class-wprus-import-export.php:79, 213, 328). The plugin also hooks core's "
                   "wp_ajax_destroy-sessions at PHP_INT_MIN+100 - earlier than core's own handler - "
                   "but that path checks BOTH current_user_can('edit_user', $id) AND "
                   "wp_verify_nonce('update-user_'.$id) before acting "
                   "(inc/api/class-wprus-api-logout.php:213-225), so the early priority buys "
                   "nothing. And refresh_logs_async answers a Subscriber with HTTP 200 but 105 "
                   "bytes containing no log content - a seeded canary was NOT returned - so there "
                   "is no disclosure to chain onto the deletion."},
        {"method": "chain",
         "detail": "Chain conclusion: the primitive is destruction of the plugin's sync audit log "
                   "by any authenticated user. It does not chain upward - no capability is gained, "
                   "no other table is reachable (the TRUNCATE target is fixed), and the read side "
                   "is closed. What it does buy an attacker is ANTI-FORENSICS: wp-remote-users-sync "
                   "logs cross-site user create/update/delete/password/role events, so an attacker "
                   "who abuses another weakness can erase the record of it afterwards. That is the "
                   "honest size of it - an integrity/availability impact on security logging, not a "
                   "takeover."},
    ],
    dynamic={"confirmed": True, "escalation_attempted": True,
             "attacker_role": "subscriber",
             "impact": "truncates wp_wprus_logs (sync audit trail); read side closed",
             "not_reached": "export/import/usernames are nonce-gated; no capability gain"},
    source="wp_ajax_wprus_clear_logs",
    rule_id="axes/nonce",
)

print("kb.record ->", kb.record(vf, {"round": "2026-08-04b", "band": "5000-50000",
                                     "seed": 731019, "axis": "nonce (engine7, in-pipeline)"}))
fs = [f for f in kb.load_findings()
      if f.get("target") == "wp-remote-users-sync" and f.get("line") == 167]
if fs:
    fid = fs[0]["id"]
    print("id ->", fid)
    print("apply_dynamic ->", kb.apply_dynamic(fid, {
        "verdict": "confirmed", "confirmed": True, "method": "http",
        "evidence": "Subscriber truncated wp_wprus_logs 6 -> 0; no-session and bogus-action "
                    "baselines both HTTP 400",
        "escalation_attempted": True,
    }, payload="POST admin-ajax.php action=wprus_clear_logs (subscriber cookie, no nonce field)"))
