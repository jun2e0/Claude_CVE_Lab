#!/usr/bin/env python
"""Record the engine-1 (manual) CF7-DTX finding and fold in the engine-3 result.

Kept as a script rather than an ad-hoc REPL so the evidence strings are reviewable
in git alongside the KB record they produced.
"""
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
    plugin="contact-form-7-dynamic-text-extension",
    version="5.0.6",
    file="contact-form-7-dynamic-text-extension.php",
    line=765,
    vuln_class="broken_access_control",
    sink="do_shortcode",
    code="wp_ajax_nopriv_wpcf7dtx -> wpcf7dtx_js_handler() -> wpcf7dtx_get_dynamic() -> do_shortcode('[' . $value . ']')",
    engines=["engine1-manual"],
    agreement=False,
    guards=["public_nonce:wpcf7dtx_ajax"],
    verdict="likely_true_positive",
    confidence="high",
    rationale=(
        "The nopriv AJAX action `wpcf7dtx` takes shortcodes[N][value] from the request and evaluates it "
        "with do_shortcode('[' . $value . ']') in utilities.php:283. The server never checks that the "
        "submitted shortcode is one the form actually declares, so an unauthenticated caller evaluates "
        "ANY shortcode registered on the site. The only gate is wp_verify_nonce($_POST['n'],'wpcf7dtx_ajax'), "
        "and that nonce is minted for logged-out visitors by wp_localize_script() in "
        "wpcf7dtx_enqueue_frontend_assets() (hooked to wp_enqueue_scripts) - i.e. it is printed into public "
        "page HTML as dtx_obj.n. A nonce the attacker can fetch is a CSRF token, not an authorization "
        "boundary. DTX's own shortcodes are access-checked (wpcf7dtx_user_can_view_post / "
        "wpcf7dtx_post_meta_key_access_is_allowed) and correctly refuse private posts and unlisted meta keys; "
        "the defect is that third-party shortcodes are reachable through the same evaluator, plus "
        "CF7_bloginfo passes its key straight to get_bloginfo() with no allowlist."
    ),
    severity_hint="high",
    diff=(
        "--- a/includes/utilities.php\n"
        "+++ b/includes/utilities.php\n"
        "@@\n"
        "-        $shortcode_output = do_shortcode($shortcode_tag);\n"
        "+        // Only evaluate shortcodes this plugin owns, and only when the request\n"
        "+        // actually corresponds to a form that declares them.\n"
        "+        $tag_name = strtok(trim($value), \" \\t\\n\");\n"
        "+        if (!in_array($tag_name, wpcf7dtx_own_shortcode_tags(), true)) {\n"
        "+            return $value;\n"
        "+        }\n"
        "+        $shortcode_output = do_shortcode($shortcode_tag);\n"
    ),
    source="$_POST['shortcodes'][N]['value']",
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "nopriv ajax -> do_shortcode of attacker-supplied tag; nonce minted on public pages",
    }],
)

status = kb.record(vf, context={
    "wordpress": "7.0.1",
    "php": "8.3.32",
    "docker_image": "wordpress:latest",
    "os": "Windows 11",
})
# kb.record() returns a STATUS ("added"/"updated"), not an id; the id is the fingerprint.
entry_id = vf.fingerprint()
print("recorded:", status, entry_id)

dyn = {
    "verdict": "confirmed",
    "method": "engine3-dynamic+chain+escalation",
    "evidence": (
        "Lab: WP 7.0.1, CF7 6.1.6, DTX 5.0.6. A CF7 form with a dtx_pageload dynamic field on a public "
        "page. (1) Anonymous GET of that page (no cookies) returns "
        "var dtx_obj = {\"ajax_url\":\"...\",\"n\":\"0a552ed1b8\"} - the nonce is public. "
        "(2) Anonymous POST admin-ajax.php action=wpcf7dtx&n=<that nonce>&shortcodes[0][value]=<tag> "
        "evaluates the tag: [CF7_bloginfo show=name] -> 'RT Research Target'; "
        "[CF7_bloginfo show=admin_email] -> 'research@localhost.test' (site admin e-mail, unauthenticated); "
        "[CF7_bloginfo show=version] -> '7.0.1'; [CF7_guid] -> a fresh GUID; "
        "[audio src=http://example.com/x.mp3 rtjunk=1] -> core shortcode executed. "
        "Control: an unregistered tag comes back unchanged, so the response distinguishes execution from echo. "
        "Negative controls: the same POST with NO nonce and with a bogus nonce both return an empty body - "
        "the nonce is required, it is simply not secret. "
        "DTX's own access checks hold: [CF7_get_post_var key=post_content post_id=<private post>] and "
        "[CF7_get_custom_field key=_rt_secret_key post_id=<same>] both return \"\"."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass. (a) Re-read the whole handler: shortcodes[] is a LIST, so one request evaluates many "
        "tags - a 4-tag batch returned name, admin_email, version and a snippet body in a single response; "
        "enumeration is cheap. (b) Traced the primitive to its read points instead of stopping at 'a shortcode "
        "runs': measured what it reaches in two configurations. Core-only floor = the 7 core shortcodes "
        "(gallery/playlist/audio/video/caption) plus DTX's own, whose only unguarded leak is "
        "CF7_bloginfo -> get_bloginfo($key) with no allowlist (admin_email, version) = C:L. "
        "With Code Snippets 3.9.6 active (1M+ installs): [code_snippet id=N x=1] and [code_snippet_source id=N x=1] "
        "returned the full stored snippet body including planted RT_SNIPPET_APIKEY_MARKER and DB password, and "
        "[code_snippet id=N php x=1] EXECUTED it - response 'RT_SNIPPET_EVAL_RAN_uid=0_key=RT_SNIPPET_APIKEY_MARKER_9f3a', "
        "i.e. admin-authored PHP ran inside the anonymous request (uid=0) = C:H. "
        "(c) Measured negative kept: the first eval attempt returned source rather than output, and the cause was "
        "my test snippet, not the plugin - content-scope snippets are eval'd as \"?>\" . $code (HTML mode), so a "
        "snippet body without a PHP open tag is echoed verbatim. Re-planted with a <?php block and the eval fired. "
        "Do not read the first result as 'eval is unreachable'. "
        "(d) Honest ceiling: the executed PHP is ADMIN-authored, not attacker-authored - this is not arbitrary RCE "
        "and is not claimed as such. (e) Did NOT rise: no XSS from the response (the handler esc_attr()s both "
        "raw_value and value, verified in the JSON above), and no write primitive - every reachable DTX shortcode "
        "is a reader."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

# Severity, stated as a range with the floor named (S I-1 step 5).
import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N = 5.3 (floor: core-only site, unauth admin-email/version disclosure) "
    "| AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N = 7.5 (measured, site also running a shortcode provider that "
    "exposes stored code - Code Snippets)"
)
rec["reachability"] = (
    "Requires the site to render, on a public page, a CF7 form whose DTX field uses the dtx_pageload option - "
    "that is what enqueues the script that prints the anonymous nonce. Measured: without dtx_pageload the page "
    "carries no dtx_obj and the handler cannot be called."
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss + reachability written")
