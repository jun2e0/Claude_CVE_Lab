#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Round 2026-08-05b (band 1k-50k, seed 447293) manual rulings.

One real finding: animated-number-counters 2.9 second-order SQL injection.
Everything else reviewed by hand -> false positive, with the reason recorded so
the KB learns the pattern.
"""
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)
sys.path.insert(0, "scripts")
from rt import kb

# ── CONFIRMED: animated-number-counters second-order SQLi (counter.php:488 = iconids sink) ──
# Dynamic PoC executed against the sister sink shortcode.php:39 (counterids column), identical
# root cause: a comma-joined id list read back from a plugin DB column is explode(',')'d and each
# element interpolated raw into  ... WHERE id={$x} .  Both columns are written raw (sanitize_text_field
# only, which keeps SQL metacharacters) from Editor+ nonce-gated pages.
dyn = {
    "verdict": "confirmed",
    "engine": "dynamic",
    "method": "dynamic+escalation",
    "class": "sql_injection",
    "privilege": "editor+ to plant; frontend sink executes unauthenticated",
    "evidence": (
        "Time-based confirmation on sister sink shortcode.php:39 (same root cause as counter.php:488). "
        "Seeded wp_anc_6310_style.counterids='(SELECT SLEEP(5))' exactly as number-counter-save.php's "
        "`UPDATE ... counterids=%s` stores it (sanitize_text_field leaves the payload byte-for-byte). "
        "Anonymous GET of a page containing [anc_6310_number_counter id=N]: EVIL 15.12s vs benign 0.12s "
        "(SLEEP*3 counter rows). counter.php:488 is the same defect reachable via the iconids writer "
        "(counter.php:30, `iconids=%s` <- $_POST['rearrange_list']) and the Editor rearrange-icon modal."
    ),
    "escalation_attempted": (
        "DB read primitive proven: comma-free boolean-time oracle "
        "`0 OR (SELECT ASCII(SUBSTRING(user_pass FROM 1 FOR 1)) FROM wp_users WHERE ID=1)=36 AND SLEEP(2)` "
        "returned 6.10s when testing admin hash[0]=='$' (0x24) vs 0.10s for =='A'. Admin hash confirmed '$wp$...'. "
        "=> an Editor (who cannot normally run SQL or read password hashes) exfiltrates wp_users hashes and "
        "wp_options secret/auth keys via the injection, and because the shortcode sink fires on EVERY "
        "unauthenticated frontend view of the planted page, extraction can be driven by anonymous requests "
        "after a single plant. Impact escalates Editor -> full administrator account takeover / site compromise. "
        "Not stackable (get_row single-statement) so injection is read-oriented (C:H, I:L)."
    ),
    "cvss_floor": "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:L/A:N ~6.5 (Editor=PR:H); ~7.1 if plant treated PR:L",
}
CONFIRM_IDS = [
    "588b9653443b842f",   # counter.php:488 sql_injection/axis_review (the sqli axis star)
    "e45d983bdfcab425",   # counter.php:488 sqli/inconclusive_authgated (custom engine, same sink)
]

# ── FALSE POSITIVES (manually reviewed) : id -> reason ──
FP = {
    # animated-number-counters
    "51c56e4480cdd642": "LFI already patched: $template_name is DB style_name checked against allowlist counter-01..30 before include; this is the fix for CVE-2024-7435 (<=2.1), present in 2.9. Admin page.",
    "70f1be907bf984d8": "LFI allowlist-gated (in_array counter-01..30 + die) in counter-menu.php:109; CVE-2024-7435 already fixed in 2.9. Admin page.",
    "be4c220b67920fb5": "LFI allowlist-gated (in_array counter-01..30 + die) in counter-menu.php:29; CVE-2024-7435 already fixed in 2.9. Admin page.",
    "31385e6b69efa35a": "unauth-ajax anc_6310_number_counter_details is registered but the handler function is never defined anywhere in the plugin -> undefined-function fatal, dead registration, not reachable.",
    "6e81ad67d2392d64": "same undefined nopriv handler anc_6310_number_counter_details (index.php:75) -> dead registration.",
    "46dc4098522091f9": "auth_bypass axis FP: anc_6310_check_license() stores the admin-entered license key via update_option on a manage_options page; the !==$key compare is not an auth decision.",
    "1e781a1a25b6ec57": "XSS FP: $_GET['page'] is only COMPARED in an if(); the echoed value is the literal 'anc-6310-active'. No user input reflected.",
    "5aff9d3b18ee4d7d": "XSS FP: $_GET['page'] compared only; echo emits literal 'anc-6310-active'.",
    "8016ad83864350cd": "XSS FP: $_GET['page'] compared only; echo emits literal 'anc-6310-active'.",
    "8eaf4bb126ded010": "XSS FP: $_GET['page'] compared only; echo emits literal 'anc-6310-active'.",
    "a1a9b5125283a1cf": "XSS FP: $_GET['page'] compared only; echo emits literal 'anc-6310-active'.",
    "a1ac76dbc433a1f7": "XSS FP: $_GET['page'] compared only; echo emits literal 'anc-6310-active'.",
    "a27aaf96dd3c514e": "XSS FP: $_GET['page'] compared only; echo emits literal 'anc-6310-active'.",
    "b94a85f71a0c5c55": "XSS FP: $_GET['page'] compared only; echo emits literal 'anc-6310-active'.",
    "ea04df448a84d028": "XSS FP: $_GET['page'] compared only; echo emits literal 'anc-6310-active'.",
    # wp-flashy-marketing-automation
    "6cfbe6cca5b7d24a": "site-wide echo of get_option('flashy_account_id') in tracking.php; the option is set from the Flashy API account during an admin-authenticated connect flow, not attacker input -> self-XSS at most.",
    "99f353e08f10094c": "XSS FP: admin settings form echoes $api_key (the plugin's own stored Flashy key) into an input value on a manage_options/nonce page; admin-controlled value, no attacker input. esc_attr hardening only.",
    "c45aa0569f011428": "XSS FP: admin settings echoes $api_key (own secret) into input value; admin-only page, admin-controlled data.",
    "bf887672b4a46abd": "XSS FP: admin page echoes the product-export URL containing $api_key; admin-only, no attacker input.",
    # wc-liqpay
    "7a251714d26c2c69": "handle_return (unauth) does NOT trust the client: it calls check_order_status()->LiqPay API action=status and only payment_complete()s on a real success response. No forge, no bypass.",
    "ce8bddf67bdbf048": "same handle_return registration (woocommerce_api_liqpay_return); server re-queries LiqPay for real status before completing. The handle_callback IPN separately verifies base64 HMAC signature with the private key (strict !==).",
    # spotify-play-button-for-wordpress
    "372b690fe602efa8": "XSS FP: settings value only echoed after being stored via update_option(intval()/sanitize_text_field()); admin-only nonce page; block attrs funnel through esc_url/esc_attr in the shortcode handler.",
    "803811f3699b7769": "XSS FP: option value echoed is intval()/sanitize_text_field()-stored; admin-only.",
    "9faab402c2e7702c": "XSS FP: spotifyplaybutton_size is stored via intval() (integer) then echoed; admin-only self page.",
    "55d2bf7758037a90": "options_write FP: nonce-verified (spotifyplaybutton_nonce_action) manage_options settings save; value sanitize_text_field'd.",
    "7de87298a2370759": "options_write FP: nonce+manage_options settings save; intval()/sanitize_text_field.",
    "c9eaf77685ab4b49": "options_write FP: nonce+manage_options settings save.",
    # resume-builder
    "175c8efe3b6e56b4": "BAC FP: rb_trash/etc verify nonce rb_edit_resumes, and that nonce is wp_create_nonce'd ONLY on admin pages gated by current_user_can('administrator') (add_menu_page cap 'administrator'). WP nonces are session/uid-bound, so non-admins cannot produce a valid one; not reachable below admin.",
    "c61f48358382cd0a": "BAC FP: rb_edit_resumes nonce is issued only on administrator-capability admin pages; uid-bound nonce blocks non-admins. Admin deleting posts is normal.",
    "f4583e9c13423364": "BAC FP: save_resume gated by the administrator-only rb_edit_resumes nonce (localized only on the manage-menu 'administrator' page).",
    "dea7e546aebb0456": "POI FP: add_post_meta($new,'_resume_settings',$old) copies get_post_meta() output (already-unserialized, re-serialized by WP); no unserialize() of request data. Also administrator-nonce gated.",
    # wikipedia-preview
    "a0efcf36e1b916ea": "BAC no meaningful impact: dismiss_review_banner (nonce-checked) only sets the WIKIPEDIA_PREVIEW_BANNER_OPTION to time()/0 (hide/show a 'please review' admin nag). No sensitive object; rejected venue.",
    # admin-color-schemer
    "b50fd6479541715b": "vendored dead code: lib/phpsass/compile-apache.php is a standalone Apache mod_actions SASS compiler demo, not included/wired anywhere in the plugin (require_once './SassParser.php' relative). Not part of the WP attack surface; print() only emits exception text.",
}

def main():
    print("== CONFIRM (SQLi) ==")
    for cid in CONFIRM_IDS:
        r = kb.apply_dynamic(cid, dyn, payload="counterids=(SELECT SLEEP(5))")
        print(f"  {cid}: {r}")
    print("== MANUAL FP ==")
    findings = {e.get("id"): e for e in kb.load_findings()}
    ok = miss = 0
    for fid, reason in FP.items():
        e = findings.get(fid)
        if not e:
            print(f"  {fid}: NOT-FOUND (already closed?)")
            miss += 1
            continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        print(f"  {fid} {e.get('target')} {e.get('file')}:{e.get('line')} -> {r}")
        ok += 1 if r == "moved" else 0
    print(f"done. confirmed={len(CONFIRM_IDS)} fp_moved={ok} fp_missing={miss}")

if __name__ == "__main__":
    main()
