#!/usr/bin/env python
"""Regression test for rt.precision against this project's ground truth.

Known FPs (from manual review) MUST be suppressed to likely_false_positive.
The dynamically-CONFIRMED finding (mycred unauth BAC) MUST survive.
Requires the referenced plugins to be present under plugins/ (skips if absent).
"""
import sys
from dataclasses import dataclass
from pathlib import Path

try:
    # cp949 consoles choke on the em-dash / arrows these tests print (see CLAUDE.md).
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WS / "scripts"))
from rt import precision  # noqa: E402


@dataclass
class VF:  # minimal stand-in for VerifiedFinding (only fields precision touches)
    file: str
    line: int
    vuln_class: str
    code: str
    verdict: str = "likely_true_positive_semgrep"
    confidence: str = "medium"
    rationale: str = "(orig) "


# (slug, VF, expect_suppressed, label)
CASES = [
    ("content-restrictor-for-divi",
     VF("freemius/includes/fs-plugin-info-dialog.php", 1058, "xss",
        "echo \"<div id='{$_tab}-title'>\";"), True, "vendor: freemius"),
    ("phone-directory",
     VF("inc/cmb/classes.fields.php", 639, "xss", "echo reset( $image );"),
     True, "vendor: cmb"),
    ("comments-import-export-woocommerce",
     VF("includes/class-wf-cmt_impexp-plugin-uninstall-feedback.php", 249, "ssrf",
        "$resp = wp_remote_post('https://feedback.webtoffee.com/wp-json/wtcmtie/v1/uninstall', array("),
     True, "hardcoded ssrf: literal on line"),
    ("v-form",
     VF("vform.php", 4092, "ssrf",
        "$response = wp_remote_get(VFORM_API_BASE.\"api/verify-key/?key=\" . urlencode($key));"),
     True, "hardcoded ssrf: ALL_CAPS const"),
    ("phone-directory",
     VF("qc-opd-ajax-stuffs.php", 88, "ssrf", "$response = wp_remote_post($url, array("),
     True, "hardcoded ssrf: 1-hop var trace ($url='https://api.openai.com')"),
    ("mapsvg-lite-interactive-vector-maps",
     VF("php/Domain/DownloadSvg/download.php", 10, "xss", "echo $_POST['svg_file'];"),
     True, "dead code: inside /* */"),
    ("suredash",
     VF("core/routers/social-logins.php", 836, "ssrf",
        "$request = wp_remote_get( 'https://oauth2.googleapis.com/tokeninfo?access_token=' . $id_token );"),
     True, "hardcoded ssrf: literal google host"),
    ("wp-fusion-lite",
     VF("includes/class-ajax.php", 37, "lfi",
        "$data = json_decode( file_get_contents( 'php://input' ), true );"),
     True, "literal read: file_get_contents(php://input) is request body, not LFI"),
    ("mycred-toolkit",
     VF("includes/addons/mycred-gamipress-importer/mycred-gamipress-importer.php", 47,
        "broken_access_control",
        "add_action('wp_ajax_nopriv_mycred_gi_import_data', array( $this, 'mycred_gi_import_data' ));",
        verdict="authz_review"),
     False, "CONFIRMED unauth BAC (mycred) — must NOT be suppressed"),
]


def main():
    passed = fails = skipped = 0
    for slug, vf, expect_sup, label in CASES:
        root = WS / "plugins" / slug
        if not root.exists():
            print(f"  [SKIP] {slug} not on disk — {label}")
            skipped += 1
            continue
        before = vf.verdict
        precision.refine([vf], root)
        suppressed = vf.verdict == "likely_false_positive"
        ok = (suppressed == expect_sup)
        passed += ok
        fails += (not ok)
        status = "PASS" if ok else "*** FAIL ***"
        print(f"  [{status}] {label}")
        print(f"           {before} -> {vf.verdict}")
        if not ok:
            print(f"           expected_suppressed={expect_sup}  got_suppressed={suppressed}")
    print(f"\n{passed} passed, {fails} failed, {skipped} skipped")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
