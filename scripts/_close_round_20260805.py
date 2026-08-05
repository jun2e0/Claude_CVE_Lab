"""Round closer (2026-08-05, band 5,000-50,000, seed 731020) - first round with engine 8."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUGS = [s.strip() for s in
         Path("scripts/_only_slugs_s731020.txt").read_text(encoding="utf-8").split() if s.strip()]
KEEP = {"74d10a37d4ddaa1f"}          # the confirmed uicore-elements finding

REASONS = {
    "uicore-elements": (
        "Promoted separately: GET uielem/v1/load_more (permission_callback=__return_true) hands a "
        "client-supplied JSON array straight into new WP_Query(), so an unauthenticated caller "
        "reads any post type in any status, full content (confirmed). The OTHER sweep row on this "
        "plugin - process_submission reaching a 'credential option' - is a FALSE POSITIVE of the "
        "sensitive-object heuristic and is the §H-7a shape exactly: Contact_Form_Service::handle() "
        "-> validate_recaptcha() reads the reCAPTCHA secret only to POST it to Google's siteverify "
        "endpoint and compare the boolean result. The secret is never returned to the caller and "
        "never rendered, so the H-7 question ('does the value reach the response?') answers no."),
    "sensei-lms": (
        "9 axis rows, all closed by reading. The authbypass row on sensei_process_registration "
        "(includes/class-sensei-frontend.php:1665) was a FALSE POSITIVE OF THE AXIS and was fixed "
        "in it this round: the handler is nonce-gated ('sensei-register') and the id passed to "
        "wp_set_auth_cookie() is the return value of wp_create_user() two lines above - the "
        "attacker is logged in as the account they just created for themselves, which is what "
        "registration means. The axis flagged it because the ARGUMENTS to wp_create_user are "
        "request-derived; minted_identity() now breaks that chain, with the shape kept as a "
        "negative control in test_axes.py. The 8 poi rows are the plugin's own settings/course "
        "structure writers reached from admin screens. engine 8 enumerated 73 entry points, 4 with "
        "no guard, none reaching a sensitive object. Note for venue if anything ever lands here: "
        "Sensei is an Automattic product, and Wordfence's Out-Of-Scope Asset List excludes all "
        "Automattic products outright."),
    "woocommerce-for-japan": (
        "7 poi WRITER rows, all on the plugin's own settings save paths behind WooCommerce admin "
        "screens (shipping/payment configuration). engine 8 found 7 entry points with 2 unguarded, "
        "neither reaching a sensitive object. No request-controlled object reaches a "
        "maybe_unserialize store from an unauthenticated or low-privilege path."),
    "tlp-portfolio": (
        "2 poi WRITER rows on the shortcode/settings path; the values are the plugin's own option "
        "array written from an admin screen, and the plugin ships no magic methods, so a smuggled "
        "object has nothing to fire."),
    "materialis-companion": (
        "1 poi WRITER row plus one unguarded entry point from engine 8. The writer is the theme "
        "companion's own import/settings option; the unguarded handler returns static template "
        "metadata and touches no sensitive object."),
    "wp-rest-api-log": (
        "1 nonce axis row and 1 unguarded entry point from engine 8's 8. This plugin's whole "
        "purpose is logging REST calls; the unguarded route serves the log-viewer UI's own data "
        "and is admin-screen bound. No write power on the unguarded path."),
    "socialfeeds": (
        "8 entry points, none unguarded (engine 8). The dataflow candidates are feed-rendering "
        "paths over the plugin's own stored settings."),
    "userheat": (
        "One high-risk scanner candidate: the plugin posts the site's userheat API key to the "
        "vendor's own analytics endpoint from an admin-gated settings screen. Fixed destination, "
        "admin-only, so neither SSRF (§H-1: the destination is a literal) nor BAC."),
}
DEFAULT = ("Reviewed this round. engine 8 (entry-point sweep) ran on this target and is recorded in "
           "knowledge/sweeps/; no unguarded entry point reached a sensitive object, and the "
           "scanner candidates are admin-gated settings screens or render paths over the plugin's "
           "own stored data.")

open_findings = [f for f in kb.load_findings() if f.get("target") in SLUGS
                 and f.get("id") not in KEEP and f.get("verdict") != "confirmed"]
print("open findings to close:", len(open_findings))
moved = 0
for f in open_findings:
    tgt, fl, line = f.get("target"), f.get("file"), f.get("line")
    if fl is None or line is None:
        continue
    if kb.mark_manual_fp(tgt, fl, int(line), REASONS.get(tgt, DEFAULT)) == "moved":
        moved += 1
print("manual FPs moved:", moved)
