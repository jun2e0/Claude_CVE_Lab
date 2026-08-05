#!/usr/bin/env python
"""Fourth pass: the second endpoint was labelled "static only" - it is not. Measured now.

Earlier the second endpoint (wp_ajax_nopriv_aux_the_recent_products) could not be exercised because
the lab had no WooCommerce, and includes/index.php:71 only loads recent-products.php when WooCommerce
is active. WooCommerce is now installed for the customer-PII work, so the gap was closed rather than
left as an assumption.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

PRIMARY = "c0e5054b070be1b8"
SECOND_BAC = "36c190bd6d5b8b7e"   # includes/elements/recent-products.php:644

NOTE = {
    "engine": "engine3",
    "verdict": "confirmed",
    "method": "escalation/chain pass #4 - second endpoint, previously static-only",
    "evidence": (
        "With WooCommerce 10.9.4 active, wp_ajax_nopriv_aux_the_recent_products is registered "
        "(previously admin-ajax returned '0' because includes/index.php:71 had not loaded the element "
        "file) and the same wp_parse_args defect is reachable there. Measured, unauthenticated, using "
        "the theme-wide 'auxin-security-nonce' that Phlox localises to every visitor: seeded a draft "
        "product (424), a private product (425) and a published one (426); "
        "data[wp_query_args][post_status]=publish returns 1979 bytes containing only post-426, while "
        "post_status=any returns 2420 bytes whose markup contains post-424 and post-425 as well.\n"
        "LIMIT, measured and worth stating: the unpublished products' NAME, LINK and PRICE are not "
        "rendered - only their post IDs appear in the CSS classes - because WooCommerce's loop "
        "template bails out for products that are not visible. So this endpoint discloses the "
        "existence and IDs of unpublished products, not their content. The full-content disclosure "
        "remains specific to load_more_element."
    ),
    "escalation_attempted": (
        "This pass exists because the report said 'requires WooCommerce active, so not reproduced in "
        "this lab' while the same report's environment section had just been updated to say "
        "WooCommerce IS active - an internal contradiction the user spotted. Rather than reword it, "
        "the endpoint was actually exercised. Result: promoted from 'static only' to 'reproduced, "
        "with a smaller disclosure than the primary endpoint'. No score change - the primary endpoint "
        "already carries C:H - but the endpoint inventory in the submission is now measured rather "
        "than assumed."
    ),
}


def main() -> int:
    print("primary  (pass #4 note):", kb.apply_dynamic(PRIMARY, NOTE))
    print("2nd BAC  (now reproduced):", kb.apply_dynamic(SECOND_BAC, NOTE))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
