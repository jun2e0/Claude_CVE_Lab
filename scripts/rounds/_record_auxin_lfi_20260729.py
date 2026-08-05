#!/usr/bin/env python
"""Second defect found by the deeper chaining pass on auxin-elements 2.17.21 (2026-07-29).

This is a SEPARATE defect from the post_status override, not a second endpoint of it
(protocol F-2: different enabler, different patch):

  post_status override -> enabler is the argument order of wp_parse_args
                          fix = swap the operands / allowlist the query args
  this one             -> enabler is an UNVALIDATED template directory
                          fix = allowlist/realpath-confine $extra_template_path

Root cause. recent-posts-grid-carousel.php:1116 (inside the same unauthenticated
load-more loop):

    include auxin_get_template_file( $template_part_file, '', $extra_template_path );

`$template_part_file` IS allowlisted; `$extra_template_path` is NOT — it comes straight
from the request attributes. The theme-side resolver (Phlox
auxin/auxin-include/include/functions.php:209-242) only rejects a URL SCHEME
(`^[a-zA-Z0-9]+://`), then does:

    if ( ! $template && $extra_template_path && $slug && file_exists( $extra_template_path . "{$slug}.php" ) )
        $template = $extra_template_path . "{$slug}.php";

`locate_template()` runs first, so this branch is only reached for an allowlisted slug the
theme does NOT ship. Measured against Phlox 2.17.20: five of the six slugs exist in
templates/theme-parts/entry/, and exactly one does not — `woocommerce/content-product`
(and, on the WooCommerce-only endpoint, `recent-products`).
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

EVIDENCE = (
    "engine3 dynamic, local Docker lab (WP + Phlox 2.17.20 + auxin-elements 2.17.21), no cookies. "
    "Planted /var/www/html/wp-content/uploads/rtinc/woocommerce/content-product.php containing a "
    "marker echo, then POSTed action=load_more_element&handler=aux_recent_posts&nonce=<public>"
    "&args[template_part_file]=woocommerce/content-product"
    "&args[extra_template_path]=/var/www/html/wp-content/uploads/rtinc . "
    "Response: {'success':true} carrying 'RT_LFI_EXECUTED_7391 uid=33 file=/var/www/html/wp-content/"
    "uploads/rtinc/woocommerce/content-product.php' - i.e. the planted PHP RAN as the web user and "
    "its output was returned to the unauthenticated caller. "
    "Relative traversal works too: extra_template_path=../../../../var/www/html/wp-content/uploads/"
    "rtinc included and executed the same file. "
    "MEASURED LIMITS (not reasoned): the filename suffix is fixed by the slug allowlist, so the "
    "included path must end in 'woocommerce/content-product.php'; a non-existent directory returns a "
    "distinguishable fatal ('There has been a critical error') because $template stays '' and "
    "include '' fatals - that difference is an unauthenticated FILE-EXISTENCE ORACLE for any "
    "<dir>/woocommerce/content-product.php; and the scheme guard does block RFI and stream wrappers "
    "(http:// and php://filter both hit exit('Invalid path scheme detected.'))."
)

ESCALATION = (
    "This finding IS the escalation result of the post_status finding's step-1 pass (re-read the same "
    "function to the end) - the bigger bug was three lines below the one that was confirmed first. "
    "Further chaining measured in the same session: "
    "(a) RCE is reachable but CONDITIONAL - the attacker controls the directory, not the filename, so "
    "it needs a writable <dir>/woocommerce/content-product.php. No unauthenticated way to create that "
    "path was demonstrated in this lab; WordPress media upload sanitises .php, and the round's own "
    "dnd-upload-cf7 (which does let an anonymous visitor name a folder [a-zA-Z0-9_-], so 'woocommerce' "
    "is allowed) renames .php to .php_.txt via CF7's wpcf7_antiscript_file_name - that part is a CODE "
    "READ, not a measurement, and is stated as such. "
    "(b) Unconditional today: arbitrary-directory include of an existing file + the file-existence "
    "oracle above. "
    "(c) No RFI / no php://filter source disclosure - the scheme guard holds (measured). "
    "(d) Same primitive exists on the WooCommerce-only endpoint wp_ajax_nopriv_aux_the_recent_products "
    "with slug 'recent-products' (recent-products.php:587); not reproduced because the lab has no "
    "WooCommerce, so the element file is not even included (includes/index.php:71). "
    "(e) A child theme shipping templates/woocommerce/content-product.php closes this path, because "
    "locate_template() then wins - so the precondition is 'the active theme does not override that "
    "template', which is the default for Phlox."
)

DYN = {
    "engine": "engine3",
    "verdict": "confirmed",
    "method": "unauthenticated HTTP POST to admin-ajax.php (no cookies) + escalation/chain pass",
    "evidence": EVIDENCE,
    "escalation_attempted": ESCALATION,
    "cvss": (
        "Claimed (always true on a default Phlox install): CVSS 3.1 "
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N = 7.5 - unauthenticated inclusion+execution of any file "
        "reachable at <attacker dir>/woocommerce/content-product.php, with output returned, plus a "
        "filesystem existence oracle. "
        "Conditional ceiling, stated as conditional: chained with ANY local file-write primitive that "
        "can create that relative path, this is remote code execution - "
        "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H = 8.1 (AC:H because the write primitive is a separate "
        "precondition), or 9.8 if the reviewer treats the precondition as commonly satisfied. "
        "I am NOT claiming unconditional RCE: no unauthenticated way to create that path was "
        "demonstrated."
    ),
    "root_cause": (
        "includes/elements/recent-posts-grid-carousel.php:1116 passes the request-controlled "
        "'extra_template_path' attribute into auxin_get_template_file(), whose only validation "
        "(Phlox functions.php:219-221) is a URL-scheme check. Path traversal and absolute paths are "
        "both accepted, and the resulting string is include()d."
    ),
    "patch": (
        "Confine the template directory: resolve with realpath() and require the result to start with "
        "get_stylesheet_directory()/get_template_directory()/the plugin's own templates dir, or drop "
        "the caller-supplied 'extra_template_path' attribute from the AJAX path entirely (the element "
        "only needs it for its own bundled WooCommerce templates, which are a constant). Also give the "
        "slug allowlist a matching template so the fallback branch is never taken."
    ),
    "endpoints": [
        "wp_ajax_nopriv_load_more_element (handler=aux_recent_posts, slug=woocommerce/content-product) - confirmed",
        "wp_ajax_nopriv_aux_the_recent_products (slug=recent-products) - same defect, needs WooCommerce, static only",
    ],
}

VF = VerifiedFinding(
    plugin="auxin-elements",
    version="2.17.21",
    file="includes/elements/recent-posts-grid-carousel.php",
    line=1116,
    vuln_class="lfi",
    sink="include auxin_get_template_file($template_part_file, '', $extra_template_path)",
    code="include auxin_get_template_file( $template_part_file, '', $extra_template_path );",
    engines=["engine1", "engine3"],
    agreement=True,
    guards=["nonce (public, minted on every front-end page - rule G-2)"],
    verdict="confirmed",
    confidence="high",
    rationale=(
        "Unauthenticated local file inclusion. $extra_template_path is a request-controlled element "
        "attribute that reaches include() through the theme's auxin_get_template_file(), which "
        "validates only the URL scheme. Reached from wp_ajax_nopriv_load_more_element, gated solely by "
        "a nonce the plugin prints into public page markup. Found by re-reading the same handler after "
        "the post_status override was confirmed (protocol I-1 step 1)."
    ),
    severity_hint="high",
    diff="",
    source="$_POST['args']['extra_template_path']",
    rule_id="manual-engine1-2026-07-29",
)


def main() -> int:
    fid = VF.fingerprint()
    print("record:", kb.record(VF), "id:", fid)
    print("dynamic:", kb.apply_dynamic(fid, DYN))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
