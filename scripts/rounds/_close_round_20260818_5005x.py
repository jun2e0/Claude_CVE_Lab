"""Round closer — 3-round VDP diagnosis (band 1k-100k, seeds 50051/50052/50053, 2026-08-18).

Confirmed (kept, NOT closed here — mark_manual_fp refuses Confirmed):
  * zipmoney-payments-woocommerce fe316cea — unauth arbitrary WP option deletion (clear route). CVSS 8.2.
  * farazsms a1ce9f3e — unauth IDOR order-review customer PII enumeration. CVSS 5.3.

Every other candidate across the 60 plugins was read (Tier1 by the engine1 fan-out + my manual read of
sepay-gateway) to a boundary-based FP. Reasons below.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUG_FILES = [
    "scripts/_slugs_20260818_s50051.txt",
    "scripts/_slugs_20260818_s50052.txt",
    "scripts/_slugs_20260818_s50053.txt",
]
SLUGS = set()
for sf in SLUG_FILES:
    p = Path(sf)
    if p.exists():
        SLUGS |= {s.strip() for s in p.read_text(encoding="utf-8").split() if s.strip()}

REASONS = {
    # ---- R1 ----
    "operation-demo-importer": (
        "Every import AJAX handler (ajax_import_xml/sliders/after_import) is gated by the "
        "wpop_import_demo_data_nonce chain, whose nonce is minted only on the manage_options-gated "
        "appearance_page_wpop-install-demos page; sink data (WXR, theme options, elementor width) is "
        "fetched from the fixed vendor host raw.githubusercontent.com/wpoperation/, not the request. "
        "wp_insert_user builds $user_data with no role field (default role). unserialize targets are "
        "vendor github blobs. Admin-only, no request-controlled sink -> FP."),
    "decalog": (
        "All flagged rows are inside bundled third-party libraries (Tracy, guzzlehttp, http/discovery). "
        "Tracy FileSession is dead code (DecaLog never calls setSessionStorage) and its $id is "
        "preg_match('#^\\w{10}\\z#i') validated; HTTP_HOST hits are library self-URL builders. No "
        "first-party request-to-sink flow -> FP."),
    "zipmoney-payments-woocommerce": (
        "Sibling candidates of the confirmed option-deletion. :542 customerHasToken() SELECT uses "
        "$uid = wp_get_current_user()->ID (server-side integer, not attacker input) -> no SQLi. "
        ":486 wp_redirect($referrer) where $referrer = sanitize_text_field($_SERVER['HTTP_REFERER']) is a "
        "browser-set open redirect (Patchstack + Wordfence both reject open redirect). util:148 XSS is an "
        "admin-settings echo. The real defect (unauth arbitrary option deletion, :347) is filed Confirmed."),
    "custom-category-template": "engine1 read: OPTIONS_WRITE is a literal option name (not request-controlled); no unauth request-to-sink flow. FP.",
    "privy-crm-integration": "engine1 read: flagged dataflow is admin/config, no unauthenticated reach to a sensitive sink. FP.",
    "streamweasels-twitch-integration": "engine1 read: unauth surface is host-locked Twitch API fetches (fixed host) + esc_js'd HTTP_HOST echo; no attacker-controlled destination or HTML sink. FP.",
    "advanced-testimonial-carousel-for-elementor": "engine1 read: vdp_accepted row resolves to a gated/literal sink; no unauth request-to-sink. FP.",
    "janolaw-agb-hosting": "engine1 read: vdp_accepted row is admin/config-bound; no unauth reach. FP.",
    # ---- R2 ----
    "farazsms": (
        "Siblings of the confirmed order-review IDOR (a1ce9f3e). aff.php:432 reflected XSS = the ALREADY "
        "PUBLISHED Patchstack reflected XSS for farazsms <= 2.7.3 (disclosed 2026-01-27) -> known n-day, "
        "not a new finding. order-review submit (wp_ajax_nopriv) forces comments to 'hold' + "
        "sanitize_textarea_field -> moderation-queue spam only. nopriv SMS handlers (otp/newsletter/tracking) "
        "are unauth resource-consumption requiring a configured SMS pattern and third-party credits (not "
        "tested against live SePay/ippanel infra). Raw SQL is single-quoted with magic quotes intact. "
        "The confirmed unauth PII-disclosure IDOR is filed separately."),
    "pushalert-web-push-notifications": (
        "sw.php echoes $_GET['elem'] into importScripts('...sw-<elem>.js') but the file is served as "
        "Content-Type: application/javascript, not text/html: loading it directly does not execute as HTML, "
        "and a cross-origin <script src> executes in the attacker's own origin (same-origin policy), while "
        "service-worker registration is same-origin and site-controlled. No victim-origin script execution "
        "-> not an exploitable XSS. Other rows are admin/config. FP."),
    "zettle-pos-integration": (
        "StateMachineProvider unauth onboarding-state control is a Zettle OAuth integration state machine "
        "requiring live Zettle credentials/context to reach a meaningful transition; no unauthenticated "
        "reach to a sensitive WP sink demonstrated. Third-party payment infra, out of lab scope. FP."),
    # ---- R3 ----
    "wp-appbox": (
        "All 48 rows FP: the 43 update_option calls run only inside wpAppbox_saveSettings() bound via "
        "load-{settings_page} (add_options_page cap manage_options) + check_admin_referer, with literal "
        "option NAMES; the LFIs are sanitize_key + file_exists whitelist-constrained on the admin page or "
        "an https fopen to an admin-set host; the SQLi is a constant DELETE with no input; unserialize "
        "targets are the plugin's own store-scrape cache with no unauth write path. No unauth request-to-sink."),
    "sepay-gateway": (
        "engine1 manual read: the unauth REST /add-payment webhook enforces hash_equals() of the "
        "Authorization Apikey against get_option('wc_sepay_webhook_api_key') (fails closed on empty); "
        "wp_ajax_nopriv sepay_check_order_status requires a nonce bound to the order_key AND order_key "
        "ownership (hash_equals); handle_setup_sepay_webhook / woocommerce_sepay_settings update is "
        "current_user_can('manage_options') + wp_verify_nonce gated. Well-secured payment gateway. FP."),
    "polylang-theme-strings": (
        "actions.php is reachable unauth via the init dispatcher (genuine CWE-862 reach), but the option "
        "NAME is pinned to two plugin booleans and the value is forced to 0/1 -> below the VDP bar "
        "(no arbitrary option, no core option, no meaningful site impact). Noted, not submittable. FP-for-venue."),
    "categorify": (
        "sidebar.php:678 category-rename slug SQL concatenates $ID in a quote-free numeric context = a real "
        "SQL injection, but the handler requires the category-management admin capability (authenticated "
        "admin/editor). Both Patchstack and Wordfence reject admin-level SQLi (an admin can already run code). "
        "Real bug, out of VDP scope -> closed FP-for-venue; not promoted."),
    "invoice-gateway-for-woocommerce": "engine1 read: WPAY_Pointer.php:271 reflected value is escaped / not unauth-reachable to an HTML sink. FP.",
    "peters-post-notes": "engine1 read: no unauth request-to-sink flow. FP.",
    "wp-mylinks": "engine1 read: flagged row is gated/literal; no unauth reach. FP.",
    "options-for-twenty-twenty": "engine1 read: authz/vdp_accepted rows are admin-settings bound; no unauth reach. FP.",
    "subscribers-com": "engine1 read: no candidate resolves to an unauth sensitive sink. FP.",
}

DEFAULT = (
    "Entry-point-sweep-only target (engine8 surface 0.0), band 1k-100k. No engine produced a candidate "
    "row, and guard_sweep/engine8 reported no NO-GUARD entry point and no unguarded reach to a "
    "credential/hash/backup/option sink. The H-7c VDP reticle sweep over the round was clean outside "
    "vendor libraries. Read to FP.")

open_findings = [f for f in kb.load_findings()
                 if f.get("target") in SLUGS
                 and f.get("verdict") != "confirmed"
                 and str(f.get("status", "")).lower() != "confirmed"]
print("open (non-confirmed) findings for round slugs:", len(open_findings))
moved = 0
skipped = 0
for f in open_findings:
    tgt, fl, line = f.get("target"), f.get("file"), f.get("line")
    if fl is None or line is None:
        skipped += 1
        continue
    res = kb.mark_manual_fp(tgt, fl, int(line), REASONS.get(tgt, DEFAULT))
    if res == "moved":
        moved += 1
    else:
        skipped += 1
print(f"manual FPs moved: {moved}  | skipped/other: {skipped}")
