#!/usr/bin/env python
"""CVE due diligence for the SECOND endpoint record, now that it is Confirmed rather than static."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import cvecheck  # noqa: E402

EVIDENCE = (
    "Same defect as finding c0e5054b070be1b8, second endpoint; the CVE analysis was redone against "
    "this file rather than inherited.\n"
    "Read in the downloaded sources: includes/elements/recent-products.php carries the identical "
    "reversed merge, wp_parse_args($wp_query_args, $args), in 2.14.0 (line 460) and at line 468 in "
    "2.15.0 / 2.15.2 / 2.15.4 / 2.17.12 / 2.17.14 / 2.17.16 and the scanned 2.17.21 - i.e. unchanged "
    "across every release examined, and never touched by any published fix.\n"
    "CVE-2025-13215 (<=2.17.13) was fixed in 2.17.14 by adding 'post_status' => 'publish' to "
    "includes/classes/class-auxels-search-post-type.php:85, which is a different file and a different "
    "endpoint (auxels_ajax_search). CVE-2025-69016 and CVE-2025-63071 (<=2.17.15) were fixed in "
    "2.17.16 by adding current_user_can('manage_options') to admin ajax handlers. Neither touches "
    "recent-products.php.\n"
    "Conclusion: NEW, same weakness class as CVE-2025-13215 (unauthenticated caller controls "
    "WP_Query post_status) at an endpoint that the 2.17.14 remediation did not cover. Per protocol "
    "F-2 this ships as ONE submission together with the load_more_element endpoint - they share the "
    "enabler and one patch fixes both - so the CVE citation is the same."
)

print(cvecheck.record("36c190bd6d5b8b7e", verdict="new", evidence=EVIDENCE, depth="source"))
