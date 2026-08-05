#!/usr/bin/env python
"""Record the BackUpWordPress subscriber-level dismiss handlers (missing cap + missing nonce)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402
from rt.verifier import VerifiedFinding  # noqa: E402

vf = VerifiedFinding(
    plugin="backupwordpress",
    version="3.14",
    file="admin/actions.php",
    line=211,
    vuln_class="broken_access_control",
    sink="wp_ajax_hmbkp_dismiss_error -> Path::cleanup() (unlinks the backup directory's .htaccess)",
    code=(
        "function dismiss_error() { Path::get_instance()->cleanup(); "
        "Notices::get_instance()->clear_all_notices(); wp_safe_redirect( wp_get_referer(), 303 ); die; } "
        "add_action('wp_ajax_hmbkp_dismiss_error', 'HM\\\\BackUpWordPress\\\\dismiss_error'); "
        "// same shape: hmbkp_dismiss_notice -> update_site_option('hmbkp_hide_info_notice', true); "
        "// hmbkp_dismiss_rate_notice -> update_site_option('hmbkp_hide_rate_notice', time()+2592000)"
    ),
    engines=["engine1-manual", "engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="medium",
    source="authenticated request to admin-ajax.php (any role, including Subscriber)",
    rationale=(
        "Three wp_ajax_ handlers registered by admin/actions.php - hmbkp_dismiss_error, hmbkp_dismiss_notice "
        "and hmbkp_dismiss_rate_notice - carry NO current_user_can() check and NO nonce check. wp_ajax_ (as "
        "opposed to wp_ajax_nopriv_) only requires *a* login, so the lowest role on the site reaches them. "
        "hmbkp_dismiss_error is the damaging one: it calls Path::cleanup(), which iterates the backup "
        "directory and @unlink()s every file that is not a .zip, not index.html, not .files and does not "
        "match /(.*-running)/. The plugin's own .htaccess - the file whose header literally says it 'ensures "
        "that other people cannot download your backup files' - matches none of those exclusions, so it is "
        "deleted. The same call also removes the in-progress database dump (database-<name>.sql, written "
        "into that directory by class-backup-engine-database.php) and the plugin's log files, and "
        "clear_all_notices() wipes the stored backup-failure notices the administrator would otherwise see. "
        "Because no nonce is checked either, the same three actions are reachable by CSRF against any "
        "logged-in user, administrators included."
    ),
    diff=(
        "--- a/admin/actions.php\n"
        "+++ b/admin/actions.php\n"
        "@@ function dismiss_error() {\n"
        "+\tcheck_ajax_referer( 'hmbkp_nonce', 'nonce' );\n"
        "+\n"
        "+\tif ( ! current_user_can( 'manage_options' ) ) {\n"
        "+\t\twp_die( '-1', 403 );\n"
        "+\t}\n"
        "+\n"
        " \tPath::get_instance()->cleanup();\n"
        " \tNotices::get_instance()->clear_all_notices();\n"
        "@@ function hmbkp_dismiss_notice() {\n"
        "+\tcheck_ajax_referer( 'hmbkp_nonce', 'nonce' );\n"
        "+\tif ( ! current_user_can( 'manage_options' ) ) {\n"
        "+\t\twp_die( '-1', 403 );\n"
        "+\t}\n"
        " \tupdate_site_option( 'hmbkp_hide_info_notice', true );\n"
        "@@ function hmbkp_dismiss_rate_notice() {\n"
        "+\tcheck_ajax_referer( 'hmbkp_nonce', 'nonce' );\n"
        "+\tif ( ! current_user_can( 'manage_options' ) ) {\n"
        "+\t\twp_die( '-1', 403 );\n"
        "+\t}\n"
        " \tupdate_site_option( 'hmbkp_hide_rate_notice', time() + 2592000 );\n"
        "--- a/classes/class-path.php\n"
        "+++ b/classes/class-path.php\n"
        "@@ class CleanUpIterator\n"
        "+\t\t// Never remove the files that protect the directory.\n"
        "+\t\tif ( in_array( $this->current()->getBasename(), array( '.htaccess', 'web.config' ), true ) ) {\n"
        "+\t\t\treturn false;\n"
        "+\t\t}\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": (
            "three wp_ajax_ handlers with neither capability nor nonce; one of them deletes the backup "
            "directory's .htaccess via Path::cleanup()"
        ),
    }],
)

status = kb.record(vf, context={
    "wordpress": "7.0.1", "php": "8.3.32",
    "docker_image": "wordpress:latest", "os": "Windows 11",
})
entry_id = vf.fingerprint()
print("recorded:", status, entry_id)

dyn = {
    "verdict": "confirmed",
    "method": "engine3-dynamic+escalation",
    "evidence": (
        "Lab: WP 7.0.1 / PHP 8.3.32 on the Apache-based wordpress image, backupwordpress 3.14. Setup ran the "
        "plugin's own code path (Path::protect_path() with wp-admin/includes/misc.php loaded, is_apache=yes) "
        "so the directory was protected exactly the way a real install protects it: "
        "/var/www/html/wp-content/backupwordpress-fed4abd9fd-backups containing .htaccess, index.html, a "
        "stand-in archive lab-site-complete-20260729.zip and a log file. A Subscriber account (rt_sub) was "
        "created and logged in over HTTP; only its wordpress_logged_in cookie was sent, never an admin "
        "cookie, and NO nonce was sent on any attack request. "
        "MATRIX: action=rt_bogus_zz -> HTTP 400 (baseline). action=hmbkp_dismiss_notice -> HTTP 200. "
        "action=hmbkp_dismiss_rate_notice -> HTTP 200. action=hmbkp_dismiss_error -> HTTP 200. "
        "STATE AFTER (re-read in a fresh request, not from the attacking request's option cache): the "
        "directory holds only index.html and the .zip - .htaccess and the log file are gone; "
        "Notices::get_notices() went from {\"lab_test\":[\"a backup failed - admin should see this\"]} to []; "
        "hmbkp_hide_info_notice = '1' and hmbkp_hide_rate_notice = '1787919738' were both written by the "
        "Subscriber. (Reading those two options inside the same request that fired the attack showed stale "
        "values - a rule 0-b trap; the fresh read is the measurement.) "
        "A/B ON THE ACTUAL PROTECTION: with .htaccess present an anonymous GET of "
        "/wp-content/backupwordpress-fed4abd9fd-backups/lab-site-complete-20260729.zip returned HTTP 403; "
        "after the Subscriber's single hmbkp_dismiss_error call the same anonymous GET returned HTTP 200 "
        "with the file body. So the deletion really does remove the download protection, it is not a "
        "cosmetic file."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass, five steps. (1) Read the handler to the end: dismiss_error also calls "
        "Notices::clear_all_notices(), so the same unauthenticated-by-role call erases the administrator's "
        "evidence that backups are failing - included in the finding. (2) Followed the primitive to its read "
        "point: the deleted .htaccess is what makes the archive unreachable, and the 403 -> 200 A/B above is "
        "that read point. The backup directory also holds database-<name>.sql (the raw DB dump, incl. "
        "wp_users hashes) while a backup runs, so the same removal exposes that too. (3) Looked for the "
        "second stage - can a Subscriber LEARN the directory name? No: the suffix is 10 hex chars of "
        "md5(serialize(shuffle([ABSPATH, time(), all WP salts]))), directory listing is blocked by "
        "index.html which CleanUpIterator deliberately preserves, and every plugin endpoint that would echo "
        "the path (hmbkp_calculate, hmbkp_is_in_progress, hmbkp_cron_test, load_enable_support) requires the "
        "hmbkp_nonce, which is minted only by wp_localize_script on the plugin's own admin page (hook "
        "HMBKP_ADMIN_PAGE, capability-gated). I could not get it, so CONFIDENTIALITY IS SCORED N AND THE "
        "'download the backup' outcome is explicitly NOT claimed for the Subscriber-only attacker. "
        "(4) Split the reachability by case and measured each: front-end requests do NOT restore .htaccess "
        "(measured - GET / and GET /?p=1 after the attack left the directory unprotected and the archive "
        "still 200), because protect_path() needs insert_with_markers(), which only exists on admin-side "
        "requests; an administrator loading ANY wp-admin page does restore it (measured - .htaccess "
        "reappeared after GET /wp-admin/). The attacker can therefore hold the directory unprotected "
        "indefinitely by re-firing the same cheap, nonce-free request. On nginx the plugin never writes "
        ".htaccess at all, so there the impact reduces to file deletion + notice clearing. (5) Scored as a "
        "range with the floor named: floor = what a Subscriber alone provably does (delete protection and "
        "log files, wipe admin notices, write two site options) = 4.3; ceiling = 7.1 (C:H) only for an "
        "attacker who already knows the backup directory name, which is stated as a precondition and not "
        "claimed. A:L (killing a running backup by deleting database-<name>.sql) is code-read reasoning, "
        "not measured, so it is left out of the claimed vector. "
        "ALSO FOUND WHILE ESCALATING, recorded separately and NOT merged into this one because it needs a "
        "different patch: hm-backdrop registers wp_ajax_nopriv_hm_backdrop_run -> "
        "HM\\Backdrop\\Server::spawn(), which call_user_func_array()s a callback taken from the transient "
        "hm_backdrop-<$_POST['key']> with no nonce and no capability, and Task::get_unique_id() derives that "
        "key as substr(sha1(serialize($callback).serialize($params)), -28) - deterministic, no secret. It is "
        "only reachable while a task is actually scheduled (300s TTL) and the reachable callbacks are the "
        "plugin's own backup/filesize jobs, so the honest impact is duplicate/early execution of work the "
        "site was already going to do - i.e. a DoS shape that both Patchstack and Wordfence exclude. "
        "Reported, not inflated."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N = 4.3 (claimed: a Subscriber deletes the backup directory's "
    "protective .htaccess and log files, wipes the administrator's backup-failure notices and writes two "
    "site-wide options - all measured) | the same three actions have no nonce, so an unauthenticated "
    "attacker reaches them by CSRF against any logged-in user: AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N = 4.3 | "
    "C:H (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N = 7.1) applies ONLY to an attacker who already knows the "
    "random backup directory name - I could not obtain it as a Subscriber, so it is a stated precondition, "
    "not the claim"
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
