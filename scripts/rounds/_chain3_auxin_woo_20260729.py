#!/usr/bin/env python
"""Third pass on the auxin-elements post_status finding: does the meta oracle reach REAL data?

Why this was run: Wordfence's Out-of-Scope list contains
"Private/Hidden/Draft/Pending/Password Protected Post Access", which is this finding's headline
impact. The only way it belongs at Wordfence is if the SAME defect demonstrably reaches something
else that IS in scope. Up to now the only secret the oracle had recovered was one we planted
ourselves, which is not a demonstration.

Everything below is measured in the local lab.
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

THIRD_PASS = {
    "engine": "engine3",
    "verdict": "confirmed",
    "method": "escalation/chain pass #3 - real-world data reachability (unauthenticated)",
    "evidence": (
        "REAL CUSTOMER PII, not a planted secret. WooCommerce's legacy (CPT) order data store keeps "
        "order fields in POST META on shop_order posts - includes/data-stores/"
        "class-wc-order-data-store-cpt.php:45 lists '_billing_email' among them. Measured with "
        "WooCommerce 10.9.4 in the lab: created an order, confirmed _billing_email / _billing_phone / "
        "_billing_first_name land in wp_postmeta, then ran the same unauthenticated oracle with "
        "wp_query_args[post_type]=shop_order and recovered the complete address "
        "'victim.customer@example.test' in 484 requests, and 'hpos.customer@example.test' in 466 on a "
        "second order. The element happily queries shop_order: post_type=shop_order with "
        "post_status=any or wc-completed both return {'success':true}.\n"
        "STORAGE-MODE BOUNDARY (measured, and the first attempt at this was contaminated - see below):\n"
        "  * legacy/CPT storage (woocommerce_custom_orders_table_enabled=no) -> order PII IS in post "
        "    meta -> oracle works;\n"
        "  * HPOS authoritative + data sync ENABLED (compatibility mode) -> post type is shop_order and "
        "    _billing_email IS in post meta -> oracle works;\n"
        "  * HPOS authoritative + sync DISABLED (the modern default for new installs) -> the post is a "
        "    'shop_order_placehold' with ZERO billing meta -> oracle does NOT reach order data.\n"
        "So the affected population is: WooCommerce stores on legacy order storage, or on HPOS with "
        "compatibility/sync turned on. NOT every WooCommerce site - that distinction is stated because "
        "claiming otherwise would be false.\n"
        "CONTAMINATION CAUGHT AND CORRECTED (protocol I-2): the first HPOS run reported post meta "
        "present with sync OFF, but that harness called DataSynchronizer::process_batch() itself "
        "('forced_sync':true), i.e. the lab was more permissive than the real configuration. Re-ran "
        "without the forced sync and the sync-OFF case came back empty. The boundary above is from the "
        "clean run."
    ),
    "escalation_attempted": (
        "Pass #3 exists because the venue analysis was wrong, not because the score moved. Wordfence "
        "explicitly excludes 'Private/Hidden/Draft/Pending/Password Protected Post Access', which is "
        "this finding's headline. Pass #3 asked whether the same primitive reaches something outside "
        "that exclusion, and it does: unauthenticated read of WooCommerce customer PII "
        "(email/phone/name/address) out of shop_order post meta, on stores using legacy order storage "
        "or HPOS compatibility mode. That is 'Unauthorized Data Access (PII / User Data)', a different "
        "class from post access.\n"
        "CVSS is unchanged at 7.5 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N) - confidentiality was already "
        "High; what changed is WHICH impact leads the report and therefore which venues can take it.\n"
        "Also fixed a real defect in our own PoC during this pass: the oracle backslash-escaped regex "
        "metacharacters, and backslashes do not survive the trip through $wpdb->prepare - measured, "
        "'^victim\\.' and '^victim\\\\.' both fail where '^victim[.]' matches. The oracle therefore "
        "stopped at the first '.', '-' or '@' in a value and looked exactly like 'the secret ends "
        "here'. Switched to per-character bracket expressions; the planted key still recovers "
        "('sk-live-9f3q') and full email addresses now recover too.\n"
        "Still NOT claimed: HPOS-with-sync-off stores are not affected via this path; no write "
        "primitive; usermeta and password hashes remain out of reach."
    ),
}


def main() -> int:
    print("primary escalation pass #3:", kb.apply_dynamic(PRIMARY, THIRD_PASS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
