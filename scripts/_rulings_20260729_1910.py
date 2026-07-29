#!/usr/bin/env python
"""engine1 (manual review) rulings for the 2026-07-29 19:10 round (same band, --pages 400)."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

UNREAD = Path(__file__).with_name("_unread_20260729_1910.txt")

RULES = [
    ("printful-shipping-for-woocommerce", "includes/class-printful-customizer.php", None,
     "TRUE POSITIVE - folded into confirmed record bfd5cfa3c05895e6 (nopriv printful_customized_thumb "
     "spends the store's Printful credential and echoes the reply; reproduced cookie-less with the "
     "outbound blocked at /etc/hosts and intercepted by pre_http_request)."),

    ("advanced-nocaptcha-recaptcha", "includes/methods/", "fp",
     "A2 hardcoded destinations: the flagged wp_remote_post targets are the providers' fixed verify "
     "endpoints returned by each method class's get_verify_url() (Google/hCaptcha/Cloudflare), with no "
     "request-controlled component in the URL. The two nopriv actions in this plugin "
     "(c4wp_ajax_verify, c4wp_validate_secret_key) are nonce-gated and only forward the captcha response "
     "to those same fixed endpoints."),
    ("advanced-nocaptcha-recaptcha", "admin/templates/help/index.php", "fp",
     "Admin help template included from the plugin's own settings screen; the include path is built from "
     "a fixed template directory."),

    ("microsoft-clarity", "clarity-page.php", "fp",
     "Admin settings screen: the outbound calls go to Microsoft's fixed Clarity API host with the "
     "admin-entered project id, and the page is capability-gated."),
    ("microsoft-clarity", "includes/brandagent-endpoint.php", "fp",
     "Vendor-fixed endpoints again (the BrandAgent host is a constant); the echoed values are the "
     "plugin's own response fields. The one open REST route in this plugin "
     "(/cart/updateattributes) writes ONLY a cookie in the caller's own browser after "
     "sanitize_text_field on every field - no site state, no other user's data."),

    ("disable-xml-rpc-api", "lib/skelet/", "fp",
     "Vendored 'skelet' options framework: the flagged call_user_func targets are callbacks from the "
     "plugin's own field registry, and the two authz hits are its admin settings save/reset actions, "
     "which run inside the framework's admin screen (capability + nonce enforced by the settings API)."),

    ("depicter", "app/src/Rules/Condition/", "fp",
     "Display-condition evaluators reading $_COOKIE / browser data to decide whether a slider shows; the "
     "'include' the scanner matched is an array include-list, not a PHP include of a request path. "
     "NOTE on this plugin's three public REST routes (depicter/v1/dynamic/*, permission_callback "
     "'__return_true'): their callback classes (Depicter\\Dynamic\\ContentTypes\\*) do not exist in the "
     "free build - grepped for both the namespace and the class names, zero hits - so the routes fatal "
     "rather than disclose anything."),

    ("display-posts-shortcode", "display-posts-shortcode.php", "fp",
     "The flagged entry point is the shortcode render callback, not a privileged action: it only runs "
     "WP_Query with attributes an editor put in the post content."),

    ("fast-indexing-api", "includes/class-instant-indexing.php", "fp",
     "Admin-only: the include target is the plugin's own template directory plus a fixed name, on a "
     "settings screen behind manage_options."),

    ("featured-image-from-url", "admin/debug.php", "fp",
     "Debug screen reachable only with manage_options; the values printed are the plugin's own diagnostic "
     "output and PHP's header() rejects CR/LF, so the header-injection reading does not hold."),

    ("menu-image", "menu-image.php", "fp",
     "The authz hit is the plugin's admin menu-item save hook, which runs inside nav-menu.php where "
     "WordPress has already enforced edit_theme_options and its own nonce."),

    ("migrate-guru", "callback/wings/fs_write.php", "fp",
     "Reachable only after BVCallbackRequest::authenticate() returns 1, which does openssl_verify over "
     "method+account secret+time+version+params MAC against a public key bundled with the plugin "
     "(migrateguru.php:132 wraps the entire callback registration in that check; the else branch answers "
     "authFailedResp). The pubkeyname parameter that selects the key file is passed through "
     "MGAccount::sanitizeKey(), so it cannot traverse out of public_keys/."),
    ("migrate-guru", "wp_admin.php", "fp",
     "Same post-authentication callback surface; the request target is the BlogVault service host from "
     "the plugin's own config."),

    ("remove-footer-credit", "remove-footer-credit.php", "fp",
     "Admin settings page include of the plugin's own view file; no request data in the path."),

    ("temporary-login-without-password", "includes/feedback/class-ig-feedback.php", "fp",
     "Deactivation-feedback POST to the vendor's fixed endpoint, triggered from the plugins screen by an "
     "administrator; no request-controlled URL component."),

    ("theme-my-login", "includes/functions.php", "fp",
     "G-3 callback not tainted: tml_array_map_recursive($callback, $array) receives $callback from its "
     "internal callers (sanitize helpers); only the array VALUES come from the request."),
    ("theme-my-login", "includes/actions.php", "fp",
     "Mirrors WordPress core's own reset-password flow: setcookie() with the login:key pair and the path "
     "portion of REQUEST_URI. PHP's setcookie() rejects CR/LF in name, value and path, so no header can "
     "be split, and the redirect target is built by remove_query_arg() from the current URL (same host)."),
    ("theme-my-login", "includes/class-theme-my-login-widget.php", "fp",
     "Widget render echoing the widget instance's own admin-configured title/args."),

    ("wpcat2tag-importer", "wpcat2tag-importer.php", "fp",
     "Importer screen registered with add_management_page (import capability); the printed values are the "
     "term names being converted and the header write is a redirect back to the same screen."),

    ("conditional-menus", "init.php", "fp",
     "Admin nav-menu screen output of the plugin's own condition labels, behind edit_theme_options."),
]


def rule_for(target, file):
    for plugin, prefix, kind, reason in RULES:
        if target == plugin and file.replace("\\", "/").startswith(prefix.replace("\\", "/")):
            return kind, reason
    return "missing", None


def main():
    kept = fp = miss = 0
    for line in UNREAD.read_text(encoding="utf-8").splitlines():
        parts = [p for p in line.split("|") if p.strip()]
        if len(parts) < 3:
            continue
        target, loc = parts[0].strip(), parts[1].strip()
        m = re.match(r"^(.*):(\d+)$", loc)
        if not m:
            continue
        file, lineno = m.group(1), int(m.group(2))
        kind, reason = rule_for(target, file)
        if kind == "missing":
            print("  [no rule]", target, file, lineno)
            miss += 1
            continue
        if kind is None:
            match = None
            for e in kb.load_findings():
                if (e.get("target") == target and e.get("file") == file
                        and int(e.get("line", -1)) == lineno):
                    match = e
                    break
            if not match:
                print("  [keep:not_found]", target, file, lineno)
                miss += 1
                continue
            p = kb.FINDINGS_DIR / f"{match['id']}.json"
            rec = json.loads(p.read_text(encoding="utf-8"))
            rec["manual_review"] = reason
            rec.setdefault("history", []).append(
                {"at": kb._now(), "engine": "manual", "verdict": "true_positive_folded", "evidence": reason})
            p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
            kept += 1
        else:
            st = kb.mark_manual_fp(target, file, lineno, reason)
            if st == "moved":
                fp += 1
            else:
                print("  [fp:not_found]", target, file, lineno)
                miss += 1
    print(f"kept={kept}  manual_fp={fp}  unresolved={miss}")


if __name__ == "__main__":
    main()
