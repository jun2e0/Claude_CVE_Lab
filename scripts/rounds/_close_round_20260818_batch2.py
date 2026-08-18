"""Round closer — Batch2 3-round VDP (band 1k-100k, seeds 50054/50055/50056, 2026-08-18).

Confirmed (kept, NOT closed here):
  * sight 8d3b1e18d5305796 — unauth non-public post (draft/private/pending/future/trash) disclosure via the
    open /wp-json/sight/v1/portfolio-more-posts REST route feeding attacker query_vars into WP_Query with no
    perm. CVSS 5.3. CVE dd: incomplete_fix of CVE-2024-9025 (that CVE's handler_post_title is patched in 1.1.8,
    but this sibling REST endpoint is still unguarded and needs no Elementor).

Real-but-deprioritized true positives (closed with honest reasons, documented in the round report):
  * acf-cpt-options-pages — CSRF (missing nonce) -> stored XSS in the manage_options settings page.
  * author-avatars — conditional stored XSS via user bio (wpautop-unescaped), needs admin to enable bio display.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUG_FILES = [
    "scripts/_slugs_20260818_s50054.txt",
    "scripts/_slugs_20260818_s50055.txt",
    "scripts/_slugs_20260818_s50056.txt",
]
SLUGS = set()
for sf in SLUG_FILES:
    p = Path(sf)
    if p.exists():
        SLUGS |= {s.strip() for s in p.read_text(encoding="utf-8").split() if s.strip()}

REASONS = {
    # ---- confirmed sight: only its non-confirmed sibling candidate ----
    "sight": (
        "The unauth non-public post disclosure via /wp-json/sight/v1/portfolio-more-posts (:312) is filed "
        "Confirmed (incomplete-fix of CVE-2024-9025). The :270 'lfi' row is require(apply_filters("
        "'sight_portfolio_item_path', SIGHT_PATH.'render/handler/portfolio-entry.php', ...)) — a literal plugin "
        "template path, not attacker-controlled. FP."),
    # ---- real-but-deprioritized true positives (honest) ----
    "acf-cpt-options-pages": (
        "TRUE POSITIVE (deprioritized, documented in round report): tpl-settings-page.php:6-7 does "
        "update_option('acf-cpt-archives', maybe_serialize($_POST['cpts'])) with NO check_admin_referer, and the "
        "settings page re-renders $_POST['cpts'] sub-values unescaped into value=\"$sub\" (:55) = CSRF -> stored "
        "XSS. But the page is add_submenu_page(manage_options)-gated, so exploiting requires tricking a logged-in "
        "admin (CSRF) and the XSS fires in admin context -> WPScan-tier, not an unauth VDP headline. Closed as "
        "reviewed; not FP in the bug sense."),
    "author-avatars": (
        "TRUE POSITIVE (conditional, documented in round report): lib/UserList.class.php:614 outputs a user's bio "
        "via wpautop() (no esc), so a low-priv user's <script> bio renders unescaped. But show_biography defaults "
        "false and roles defaults to admin+editor; a low-priv (subscriber/author) injection only renders if an "
        "admin configures the widget/shortcode to show that role's biography. Conditional stored XSS -> WPScan-tier. "
        "Closed as reviewed."),
    # ---- R1 FP (engine1 fan-out + manual) ----
    "thinkrank": (
        "MCP/AI plugin, 22 entry points read. SSRF destinations are fixed vendor hosts (openai/openrouter/google); "
        "SQLi uses $wpdb->prepare + in_array-whitelisted identifiers + (int) intervals; POI routes through "
        "Safe_Unserializer(allowed_classes=false) or maybe_unserialize on the plugin's own stored settings; the "
        "unauth MCP/OAuth REST endpoints self-authenticate. No unauth request-to-sensitive-sink. FP."),
    "zoho-marketinghub": (
        "24 entry points read. Every wp_remote_* destination is ZMHUB__HUB_URL/ACCOUNTS_URL . get_option("
        "'zmhub_domname') (allowlisted com/eu/in/com.au/jp/ca) . fixed path — no scheme/host/path control; all "
        "admin-gated. SQLi guarded by FILTER_VALIDATE_INT/intval/prepare. Stored script is admin+nonce written from "
        "the Zoho API. FP."),
    "meks-video-importer": "engine1 read: wp_handle_sideload path is admin-gated import; no unauth request-to-sink. FP.",
    "restaurant-cafe-addon-for-elementor": "engine1 read: candidates resolve to gated/literal sinks; no unauth reach. FP.",
    "ceske-sluzby": "engine1 read: no unauth request-to-sensitive-sink flow. FP.",
    "uber-nocaptcha-recaptcha": "engine1 read: high_risk/vdp_high row is admin/config-bound; no unauth reach. FP.",
    "plugin-activation-tracker": "engine1 read: vdp row resolves to a gated/literal sink. FP.",
    "advanced-image-comparison-for-elementor": "engine1 read (Tier2): vdp_accepted row is gated/literal; no unauth reach. FP.",
    "wp-user-switch": (
        "engine1 manual read: user_switch() is gated by is_user_logged_in() + wpus_allow_user_to_admin_bar_menu() "
        "(admin or wpus_allow_users allowlist) + wp_verify_nonce('wp_user_switch_req') + wpus_check_caps_level() "
        "= target allcaps count <= switched-from allcaps count, where switched-from is a wp_validate_auth_cookie-"
        "verified custom cookie. A low-priv user can only switch to same/lower privilege; no switch-up to admin. "
        "wp_safe_redirect mitigates the trailing open redirect. FP."),
    "log-http-requests": (
        "engine1 manual read: class-query.php:37 ORDER BY $orderby $order is preceded by in_array whitelists "
        "(['url','runtime','date_added'], ['ASC','DESC']) + sanitize_sql_orderby; LIMIT uses %d prepared; the "
        "wp_ajax_lhr_query handler requires current_user_can('manage_options'). No SQLi. FP."),
    "user-spam-remover": (
        "engine1 manual read: getListSQL LIMIT $limit is (int)-cast at remove():467 before reaching the query; the "
        "whole flow is current_user_can('manage_options')+'remove_users' admin-gated. FP."),
    # ---- R2 FP ----
    "mail-subscribe-list": (
        "engine1 read: XSS rows emit only literal selected/checked via boolean ternary (option values never echoed); "
        "SQLi rows are literal no-input SELECTs or $wpdb->prepare; CSV import reads $_FILES tmp_name only (no "
        "move_uploaded_file/webroot write). Two A-type CSRFs (no nonce) touch only plugin subscriber rows/widget "
        "text. FP."),
    "christmasify": (
        "engine1 read: options() save is add_menu_page(manage_options)+check_admin_referer gated with literal option "
        "names. The snow_speed/music values echo unescaped into a <script> string (admin-only stored XSS) but the "
        "ONLY writer is that manage_options+nonce handler -> admin already has unfiltered_html; no unauth/low-priv "
        "write path. FP."),
    "di-themes-demo-site-importer": (
        "engine1 read: the wp_handle_upload/media_handle_sideload calls are inside the bundled OCDI (One Click Demo "
        "Import) library, reached only through admin-gated import AJAX; no unauth file-upload entry. FP."),
    "404-redirected": "engine1 read: candidates resolve to admin-gated log/redirect management; no unauth request-to-sensitive-sink. FP.",
    "squelch-tabs-and-accordions-shortcodes": "engine1 read: shortcode output is author-authored; high_risk rows are gated/literal. FP.",
    # ---- R3 FP ----
    "recurio": (
        "16 entry points read: REST /settings PUT is current_user_can('manage_options'); unauth "
        "recurio_get_subscription_variations returns only public storefront product data (check_ajax_referer + "
        "public catalogue); all customer-portal handlers enforce check_ajax_referer + is_user_logged_in + "
        "get_current_user_id()==customer_id ownership; XSS rows are boolean-ternary CSS classes. FP."),
}

DEFAULT = (
    "Entry-point-sweep-only target (engine8 surface 0.0), band 1k-100k. engine8/guard_sweep reported no NO-GUARD "
    "entry point and no unguarded reach to a credential/hash/backup/option sink; the H-7c VDP reticle sweep over "
    "the round was clean outside vendor libraries (the two SQLi sweep hits - log-http-requests ORDER BY, "
    "user-spam-remover LIMIT - were read to FP: whitelisted/int-cast + admin-only). Read to FP.")

open_findings = [f for f in kb.load_findings()
                 if f.get("target") in SLUGS
                 and f.get("verdict") != "confirmed"
                 and str(f.get("status", "")).lower() != "confirmed"]
print("open (non-confirmed) findings for batch2 slugs:", len(open_findings))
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
