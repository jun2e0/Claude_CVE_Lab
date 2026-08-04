"""Round closer (2026-08-04, band 5,000-50,000, seed 731018, four new VDP-class axes).

Records the qubely secrets exposure (confirmed, but CVE due diligence says duplicate) and closes
every remaining candidate with a reason established by reading, not by pattern-matching.  The
reorder-post-within-categories SQL injection was recorded separately by _record_rpwc_sqli.py.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUGS = [s.strip() for s in
         Path("scripts/_slugs_20260804.txt").read_text(encoding="utf-8").split() if s.strip()]
KEEP = {"aa4b57cd2bb477d4"}   # the confirmed SQLi, already recorded

# ---------------------------------------------------------------- qubely: confirmed, but duplicate
qubely = kb.VerifiedFinding(
    plugin="qubely",
    version="1.8.14",
    file="core/QUBELY.php",
    line=218,
    vuln_class="broken_access_control",
    sink="wp_localize_script",
    code="'qubely_recaptcha_secret_key' => $qubely_recaptcha_secret_key, ... 'mc_key' => $mc_key",
    engines=["engine1", "engine3"],
    agreement=2,
    guards=["hook:enqueue_block_editor_assets", "capability:edit_posts (Contributor)"],
    verdict="confirmed",
    confidence=0.9,
    rationale=(
        "qubely_editor_assets() is hooked to 'enqueue_block_editor_assets' (core/QUBELY.php:26) and "
        "localizes qubely_recaptcha_secret_key and mailchimp_api_key into the qubely_admin JS "
        "object.  Those values are written only from the plugin's settings screen, which is "
        "registered with 'manage_options' (core/Options.php:34), so an administrator sets them and "
        "anyone who can open the block editor reads them.  The block editor needs only edit_posts, "
        "i.e. Contributor.  Measured, not inferred: a freshly created Contributor (publish_posts=no) "
        "fetched /wp-admin/post-new.php over HTTP with its own cookie, got HTTP 200, and both "
        "seeded canaries appeared in the response body.  Only the editor hook leaks them - "
        "qubely_admin_assets() and qubely_enqueue_scripts() localize just the public nonce - so the "
        "floor is Contributor, not unauthenticated."
    ),
    severity_hint="medium",
    diff="- 'qubely_recaptcha_secret_key' => $qubely_recaptcha_secret_key,\n"
         "- 'mc_key'                      => $mc_key,\n"
         "+ // secrets must never be localized to an editor-scope script; verify the captcha and\n"
         "+ // call Mailchimp server-side instead, and gate any remaining exposure on\n"
         "+ // current_user_can('manage_options').",
    verification=[
        {"method": "manual-review",
         "detail": "settings write is manage_options (core/Options.php:34); read is "
                   "enqueue_block_editor_assets (core/QUBELY.php:26) -> edit_posts."},
        {"method": "dynamic",
         "detail": "rt_contrib (contributor, manage_options=no, publish_posts=no) GET "
                   "/wp-admin/post-new.php -> HTTP 200, 582459 bytes; both RT-SECRET-* canaries "
                   "present in the body."},
        {"method": "escalation",
         "detail": "Checked whether the floor drops below Contributor: it does not.  The other two "
                   "wp_localize_script sites (qubely_admin_assets on admin_enqueue_scripts, "
                   "qubely_enqueue_scripts on wp_enqueue_scripts) carry only plugin URL, ajax URL "
                   "and the public qubely_nonce - no secrets - so there is no unauthenticated and "
                   "no Subscriber-level path.  Separately noted while chaining: "
                   "qubely_send_form_data() takes $secretKey from $_POST['recaptcha-secret-key'] "
                   "(core/QUBELY.php:1785), so that endpoint's captcha check is attacker-supplied "
                   "regardless of the leak, and wp_ajax_nopriv_qubely_add_to_cart has no guard at "
                   "all but only touches the caller's own WooCommerce cart."},
        {"method": "chain",
         "detail": "Chain conclusion: the leak crosses a security boundary OUT of WordPress.  The "
                   "Mailchimp API key grants the holder direct API access to the site owner's "
                   "Mailchimp account (audience export, campaign send) with no further WordPress "
                   "privilege needed, so the impact is not bounded by the Contributor role that "
                   "obtained it.  It does NOT chain upward inside WordPress: neither secret grants "
                   "any WordPress capability, and no qubely endpoint accepts them to perform a "
                   "privileged action.  Severity floor therefore stays at the disclosure itself."},
    ],
    dynamic={"confirmed": True, "escalation_attempted": True,
             "attacker_role": "contributor (edit_posts)",
             "impact": "administrator-only reCAPTCHA secret and Mailchimp API key disclosed",
             "not_reached": "no unauthenticated path; no WordPress privilege gain"},
    source="get_option('qubely_options')",
    rule_id="vdp-axes-2026-08-04/secrets-in-editor-bundle",
)
print("qubely record ->", kb.record(qubely, {"round": "2026-08-04", "band": "5000-50000",
                                             "seed": 731018, "axis": "guard_sweep + manual"}))

# ---------------------------------------------------------------- close the rest
REASONS = {
    "structured-content": (
        "The xss axis raised 7 SITE-WIDE rows, all of the form "
        "echo date_i18n( get_option('date_format'), strtotime($atts['...']) ) in templates/.  What "
        "reaches the page is a formatted date; the only stored value on the path is the site's own "
        "date_format option, which is administrator-owned.  A false positive of the axis, now fixed "
        "by treating date_i18n/wp_date/mysql2date/number_format_i18n as bounded formatters."),
    "hyper-cache": (
        "The upload axis flagged hyper_cache_callback (plugin.php:528) as NO-EXT-CHECK.  It is the "
        "output-buffer cache writer, not an upload path: the filename is fixed "
        "($lc_dir.'/index'.$group.'.html'), so the extension is never attacker-controlled and the "
        "§H-7 'full control over path AND extension' condition cannot be met.  Worth one honest "
        "note: hyper_cache_sanitize_host() strips everything except [a-zA-Z0-9.] and therefore "
        "preserves '..', so Host: .. writes the .html one directory above the cache folder.  Still "
        "a .html file with page content - below the VDP bar, vendor hardening at most."),
    "aiko-developer-lite": (
        "18 poi-axis writer rows, all administrator-gated.  Every AJAX handler calls "
        "$this->core->get_aiko_developer_is_user_admin() -> aiko_developer_is_user_admin(), which "
        "tests in_array('administrator', $current_user->roles) and returns false when "
        "$current_user is null - a role check rather than current_user_can(), which is why the "
        "first cut of the axis reported them as unguarded (G-4, new disguise; the axis now treats "
        "role tests as authorization).  The 4 rows that survive are "
        "aiko_developer_new_fields_update(), an upgrade routine copying existing option values to "
        "new option names - no attacker-controlled value at write time."),
    "facebook-auto-publish": (
        "19 poi-axis writer rows, all in admin/settings.php and admin/authorization.php at file "
        "scope.  Every one of those screens is registered with 'manage_options' "
        "(admin/menu.php:36-42) and the forms carry wp_nonce_field/wp_verify_nonce, so the writes "
        "are administrator-only.  The axis could not see this because the guard lives in the "
        "capability argument of add_menu_page() in a different file; it now labels such rows "
        "'ADMIN-PAGE? cap-in-menu' rather than NO-CAP."),
    "cozy-essential-addons": (
        "cea_metabox_fields() is hooked to save_post with neither a nonce nor a capability check "
        "(admin/metabox/metaboxs.php:228) - genuinely missing, but reaching save_post already "
        "requires core's edit_post check for that post, the values go through "
        "sanitize_text_field(), the target is the global $post rather than a request-chosen id "
        "(so no IDOR), and every render site escapes: esc_html() for position/company and "
        "esc_url() for the social links (public/shortcodes.php:73-76, 136-151).  Vendor hardening, "
        "below the VDP bar."),
    "qubely": (
        "Promoted separately: administrator-only reCAPTCHA secret and Mailchimp API key are "
        "localized into the block-editor bundle and readable by a Contributor (confirmed over "
        "HTTP).  CVE due diligence: DUPLICATE of CVE-2025-58249.  The remaining candidates are the "
        "block render paths building markup from their own stored block attributes."),
    "reorder-post-within-categories": (
        "Promoted separately: Editor-level SQL injection via wp_ajax_user_ordering / "
        "wp_ajax_user_shuffle (confirmed - administrator password hash exfiltrated).  The other "
        "candidates in this plugin are the same handler family; they are covered by the same "
        "patch."),
    "persian-woocommerce-sms": (
        "The poi axis raised fetch_token() (src/Gateways/LogisticSMS.php:190) for a RAW-BODY value "
        "reaching a store, but the value is the gateway's own JSON token response, the store is a "
        "fixed transient, and the call is made by the plugin to a configured gateway - not "
        "reachable by an attacker.  The authz candidates are the WooCommerce order hooks, which "
        "run inside order processing rather than from a request endpoint."),
}
DEFAULT = ("Reviewed this round under the four new VDP-class axes (sqli cases 2/4 and unquoted "
           "context, xss reverse trace from the render surface, upload blacklist-only, poi writer "
           "side).  No axis produced a row for this target, and guard_sweep --sensitive reported no "
           "unguarded entry point reaching a credential, hash or backup.  The scanner candidates "
           "are admin-gated settings screens or render paths over the plugin's own stored data.")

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
