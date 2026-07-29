#!/usr/bin/env python
"""CVE due diligence (full F-3) for the auxin-elements LFI finding."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import cvecheck  # noqa: E402

EVIDENCE = (
    "Full F-3 (old sources read + patch diff). Downloaded auxin-elements 2.14.0 / 2.15.0 / 2.15.2 / "
    "2.15.4 and compared with the scanned 2.17.21.\n"
    "(1) CVE-2023-37888 ('Unauthenticated Local File Inclusion', path traversal, <=2.14.0) is THIS "
    "primitive. In 2.14.0 the same line exists at recent-posts-grid-carousel.php:1098 - "
    "include auxin_get_template_file($template_part_file, '', $extra_template_path) - and that file "
    "contains NO acceptedTemplateFiles allowlist (grep count 0), so back then BOTH halves of the path "
    "were attacker-controlled and it was an arbitrary-file include.\n"
    "(2) The fix landed in 2.15.0, which introduced $acceptedTemplateFiles plus the in_array() check "
    "(grep count 2 from 2.15.0 onward). That patch constrained only the FILENAME half.\n"
    "(3) The directory half was never touched: 'extra_template_path' => '' is still a plain request "
    "attribute (line 851 in 2.17.21), and the theme-side resolver still validates only the URL scheme "
    "(Phlox auxin/auxin-include/include/functions.php:219-221).\n"
    "(4) The allowlist contains one slug the theme does not ship - woocommerce/content-product. "
    "Verified: five of the six slugs exist under phlox/templates/theme-parts/entry/, that one does "
    "not. So locate_template() fails for it and control still reaches "
    "$extra_template_path . \"{$slug}.php\". Reproduced unauthenticated in the lab: the planted file "
    "executed as uid=33 and its output was returned.\n"
    "Conclusion: INCOMPLETE FIX of CVE-2023-37888, not a new bug. The 2.15.0 remediation bounded the "
    "filename but left the directory attacker-controlled, so an unauthenticated local file inclusion "
    "survives in 2.17.21 with the suffix fixed to woocommerce/content-product.php. The report must "
    "cite CVE-2023-37888 so the vendor patches the half its own fix missed."
)

print(cvecheck.record(
    "251d977e8bd5592c",
    verdict="incomplete_fix",
    evidence=EVIDENCE,
    cve="CVE-2023-37888",
    depth="source",
))
