#!/usr/bin/env python3
"""Record VDP round (1k-10k, VDP, seed 210823) confirmed finding + close FP candidates."""
from __future__ import annotations
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)

from scripts.rt import kb
from scripts.rt.report import VerifiedFinding

# ---------- collapsing-categories — Contributor+ Stored XSS via unescaped Gutenberg block attributes ----------
cc_xss = VerifiedFinding(
    plugin='collapsing-categories',
    version='3.0.12',
    file='collapscat.php',
    line=199,
    vuln_class='stored_xss_contributor_block_attribute',
    sink="inline <script> emitted by collapsCat(): \"var expandSym='$expandSym';\" (:199) / "
         "\"var collapseSym='$collapseSym';\" (:200) / addExpandCollapseCat(...,'$expandSym','$collapseSym',...) (:205), "
         "where $expandSym/$collapseSym = block attributes customExpand/customCollapse (via symbols.php when expand==4). "
         "Secondary HTML-context sink: \"<h2 class='widget-title'>$title</h2>\" (:69) where $title = block attribute widgetTitle.",
    code="$html .= \"var expandSym='$expandSym';\\n\";  // $expandSym = $customExpand (block attr), no esc_js/esc_html",
    engines=['engine1-manual', 'engine3-dynamic'],
    agreement=True,
    guards=['NONE — render_callback (collapscat.php:55) and collapsCat() (:180) perform no output escaping on block '
            'attributes; block.json declares widgetTitle/customExpand/customCollapse as plain strings with no '
            'sanitization on save or on the REST block-renderer. Authorization relies entirely on WP core '
            '(edit_posts = Contributor+ to insert the block / call the block-renderer).'],
    verdict='confirmed',
    confidence='high',
    rationale=(
        "collapsing-categories registers a DYNAMIC Gutenberg block 'collapsing/categories' (build/block.json, "
        "render_callback=CollapsCat::render_callback, collapscat.php:218-224). render_callback and the shared collapsCat() "
        "helper echo block attributes into the page WITHOUT any output escaping: "
        "(1) HTML context — widgetTitle -> \"<h2 class='widget-title'>$title</h2>\" (:69); "
        "(2) JS-string context — when the 'expand' attribute == 4, symbols.php sets $expandSym=$customExpand / "
        "$collapseSym=$customCollapse, which collapsCat() prints into an inline <script> as "
        "\"var expandSym='$expandSym';\" (:199-200) and addExpandCollapseCat(...,'$expandSym',...) (:205). "
        "Reachable by any Contributor+ (edit_posts): insert the block into a post with a malicious attribute. "
        "DYNAMICALLY CONFIRMED 2026-08-21 (WP 7.0.1, WooCommerce active, collapsing-categories 3.0.12) as the real "
        "attacker (contributor 'xsscontrib', cookie login + wp/v2 REST, exactly as the block editor saves): "
        "  * HTML path (widgetTitle=<img src=x onerror=alert()>) does NOT survive a contributor save — WordPress "
        "    wp_filter_post_kses (contributor lacks unfiltered_html) entity-encodes the block delimiter and strips the "
        "    onerror handler; so the front-end/editor-preview stored path via widgetTitle is NEUTRALIZED for low-priv, and "
        "    the block-renderer REST (/wp/v2/block-renderer/collapsing/categories?context=edit) only reflects the caller's "
        "    own attributes back to the caller = self-XSS. Reported honestly, NOT the exploit. "
        "  * JS-string path IS exploitable: attributes {expand:'4', customExpand:\"';alert('CCJSXSS');//\"} contain NO "
        "    angle brackets, so kses leaves them intact — the block delimiter survives the contributor REST save verbatim "
        "    (confirmed by reading back content.raw). After the post is published (normal editorial approval of a "
        "    contributor submission), an ANONYMOUS front-end request rendered "
        "    \"var expandSym='';alert('CCJSXSS');//';\" in the inline <script> => arbitrary JS executes for every visitor. "
        "Root cause: missing output escaping (esc_js/esc_html/esc_attr) on block attributes in render_callback/collapsCat "
        "(+ block.json declares them unsanitized strings). CWE-79. CVSS 3.1 6.4 "
        "(AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N). Venue WPScan: Patchstack's standard Bug Bounty program EXCLUDES "
        "contributor-level stored XSS (accepts only site-wide stored XSS injectable by Unauth/Subscriber/Customer), and "
        "Wordfence excludes mid-level (contributor) privilege for this tier; WPScan accepts Contributor+ Stored XSS. "
        "VDP freshness OK (updated 2026-02-05, within 3 years). CVE-DD: probably_new (no public collapsing-categories XSS "
        "advisory; recent changelog fixes are SQLi only — 3.0.12 'Fixed possible SQL injection', earlier REST SQLi). "
        "The XSS is present in the LATEST version 3.0.12 (potential 0-day)."
    ),
    severity_hint='medium',
    diff="",
    verification=[
        {"method": "manual", "evidence": "read collapscat.php:55-84 (render_callback), :180-208 (collapsCat inline <script>), "
         "symbols.php (expand==4 -> $expandSym=$customExpand), build/block.json (widgetTitle/customExpand/customCollapse = "
         "type string, no sanitize; dynamic block, no save()). No esc_* on any attribute output."},
        {"method": "dynamic-verification", "evidence": "contributor (edit_posts) via cookie-login + POST /wp-json/wp/v2/posts: "
         "(a) widgetTitle <img onerror> is stripped by wp_filter_post_kses on save (content.raw shows entity-encoded "
         "delimiter + onerror removed) -> HTML path not low-priv exploitable (honest negative); "
         "(b) {expand:4,customExpand:\"';alert('CCJSXSS');//\"} survives the save verbatim (content.raw intact); after "
         "publish, anonymous GET of the post rendered \"var expandSym='';alert('CCJSXSS');//';\" unescaped in the inline "
         "<script> => stored XSS executes for all visitors."},
        {"method": "escalation", "evidence": "Chain (§I): the stored payload executes in the browser of ANY visitor to the "
         "published post, including a logged-in Administrator/Editor who browses the front-end (or opens the pending "
         "submission). JS in an admin's authenticated session can read the admin REST nonce and call privileged endpoints "
         "(create an administrator, install/activate a plugin -> RCE) = full site takeover. CONDITIONAL on a privileged "
         "user viewing the attacker's post (realistic for a submitted-for-review contributor post). Base score kept at the "
         "contributor-stored-XSS level (S:C, C:L/I:L); the takeover is the conditional escalation, not asserted in the base "
         "CVSS. No unconditional privesc primitive in the plugin itself."},
    ],
    dynamic={
        "confirmed": True,
        "role": "contributor (edit_posts)",
        "endpoints": ["POST /wp-json/wp/v2/posts (block save)",
                      "front-end permalink render (do_blocks -> render_callback)",
                      "/wp-json/wp/v2/block-renderer/collapsing/categories (self-XSS only)"],
        "escalation_attempted": "stored XSS -> admin-session JS on admin front-end view -> create-admin/install-plugin "
                                "takeover (conditional). widgetTitle HTML path neutralized by kses for contributor "
                                "(honest negative); JS-string customExpand/customCollapse path confirmed exploitable.",
    },
    source='manual+dynamic',
    rule_id='collapsing-categories-contributor-stored-xss-block-attr',
)

r = kb.record(cc_xss)
print(f"[record] {cc_xss.plugin} {cc_xss.version} @ {cc_xss.file}:{cc_xss.line} -> {r}  fp={cc_xss.fingerprint()}")

# ---------- close backstop FP candidates (deep-read verdicts from the 10-way VDP fan-out) ----------
FPS = [
    # tabs-pro — metabox/ is the humanmade "Custom Meta Boxes" library; the plugin's own meta box declares only
    # group/text/select/wysiwyg fields, so the file/post_select field classes are never instantiated (dead paths).
    ('tabs-pro','metabox/classes.fields.php',54,
     'Deep-read: CMB (humanmade Custom Meta Boxes) library. call_user_func/_array targets target CONFIG-defined callbacks '
     '(values_callback/save_callback/data_delegate/box[callback]), not request data; no eval/system/exec on input. FP (rce/needs_review).'),
    ('tabs-pro','metabox/classes.fields.php',575,
     'Deep-read: CMB field html() render escaped via esc_attr/esc_html; no request value echoed, and the plugin does not '
     'wire this field type (its meta box uses only group/text/select/wysiwyg). Admin-scope at most. FP (xss/semgrep).'),
    ('tabs-pro','metabox/classes.fields.php',923,
     'Deep-read: CMB library field-class method over config-defined callbacks; not attacker-controlled. Field class not '
     'instantiated by this plugin. FP (rce/needs_review).'),
    ('tabs-pro','metabox/classes.fields.php',1035,
     'Deep-read: CMB post_select/file field callback; nonce(cmb_select_field)+current_user_can(edit_post) gated AND the '
     'nonce is never minted because the plugin declares no such field. FP (rce/needs_review).'),
    ('tabs-pro','metabox/classes.fields.php',1077,
     'Deep-read: same CMB post_select/file field family as :1035 — config callback, gated + nonce never minted. FP (rce).'),
    ('tabs-pro','metabox/classes.fields.php',1278,
     'Deep-read: cmb_ajax_post_select handler; wp_verify_nonce(cmb_select_field)+current_user_can(edit_post) gated, returns '
     'only post IDs/titles, and the nonce is never minted (no post_select field used). FP (rce/needs_review).'),

    # crowdsec — security/WAF plugin; first-party inc/ tree fully read. All admin handlers effectively admin-gated.
    ('crowdsec','inc/Admin/init.php',350,
     'Deep-read: admin_post_crowdsec_* handler; checks a nonce whose action string is minted via wp_create_nonce ONLY on '
     'manage_options pages (settings.php/advanced-settings.php) — a subscriber never receives it and cannot forge the HMAC, '
     'so effectively admin-gated. Type A. FP (header_injection/inconclusive_authgated).'),
    ('crowdsec','inc/Admin/init.php',359,'Deep-read: same admin_post_crowdsec_* family as :350 (nonce minted only on manage_options pages). Type A. FP.'),
    ('crowdsec','inc/Admin/init.php',368,'Deep-read: same admin_post_crowdsec_* family as :350. Type A. FP.'),
    ('crowdsec','inc/Admin/init.php',377,'Deep-read: same admin_post_crowdsec_* family as :350. Type A. FP.'),
    ('crowdsec','inc/Admin/init.php',387,'Deep-read: same admin_post_crowdsec_* family as :350. Type A. FP.'),
    ('crowdsec','inc/Admin/init.php',398,'Deep-read: same admin_post_crowdsec_* family as :350. Type A. FP.'),
    ('crowdsec','inc/templates/settings.php',87,
     'Deep-read: echo $_SERVER[REMOTE_ADDR] unescaped, BUT REMOTE_ADDR is the TCP peer (not header/request-spoofable) and '
     'the page is manage_options-gated. Non-attacker-controlled + admin-scope. FP (xss/semgrep).'),
    ('crowdsec','inc/templates/settings.php',96,'Deep-read: same REMOTE_ADDR echo family as :87 (TCP peer, manage_options page). FP (xss/semgrep).'),
    ('crowdsec','inc/Admin/advanced-settings.php',61,
     'Deep-read: register_setting/network-save of a FIXED crowdsec_* option key, gated by manage_options/super-admin + nonce; '
     'attacker controls neither option name nor reaches it unauth. Type A. FP (options_write/inconclusive_authgated).'),
    ('crowdsec','inc/Admin/settings.php',38,'Deep-read: same fixed-key settings-save family as advanced-settings.php:61 (manage_options+nonce). Type A. FP.'),
    ('crowdsec','inc/Admin/theme.php',47,'Deep-read: multisite theme-settings save; sanitize_text_field on fixed crowdsec_theme_* keys, super-admin + nonce gated. Type A. FP.'),

    # price-by-user-role-for-woocommerce — full includes/ read; every state-changing handler nonce+capability gated.
    ('price-by-user-role-for-woocommerce','includes/components/plugin-tracking/class-plugin-tracking.php',236,
     'Deep-read: Tyche/Appsero-style OPT-IN telemetry component. The option write (and any (de)serialization here) is '
     'nonce+manage_options gated and its destination/keys are fixed; body fields only (CWE-862 at most, gated). The ONLY '
     'unserialize in the whole plugin is migration.php:163 maybe_unserialize of a get_option() DB value during '
     'plugin-upgrade migration — NOT attacker request input — so the engine7 POI star is a FALSE POSITIVE (DB-option '
     'source, no reachable request path). FP (options_write/inconclusive_authgated + php_object_injection/axis_review).'),
    ('price-by-user-role-for-woocommerce','includes/admin/class-notices.php',61,
     'Deep-read: admin notice dismissal writing a FIXED option key; nonce + capability gated, notice content is wp_kses_post '
     'and set internally by add_notice() (not from request). Type A. FP (options_write/likely_true_positive_dataflow).'),
]
for slug, f, ln, reason in FPS:
    r = kb.mark_manual_fp(slug, f, ln, reason)
    print(f"[fp] {slug} {f}:{ln} -> {r}")
