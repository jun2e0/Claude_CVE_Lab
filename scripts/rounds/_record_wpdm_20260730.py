"""Record the download-manager 3.3.67 weak-comparison finding (round 3, 2026-07-30 20:51).

Deliberately recorded at its real size: this is NOT a full authentication bypass. It is a loose
comparison that widens the accepted password set, in a handler the vendor has already hardened
ELSEWHERE in the same release - which is what makes it worth reporting at all.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb                       # noqa: E402
from rt.verifier import VerifiedFinding  # noqa: E402

SLUG, VER = "download-manager", "3.3.67"

ESCALATION = (
    "BOUNDED, not raised. Measurements:\n"
    "  E1 delivery - the endpoint issues a real download link "
    "(/download/<slug>/?wpdmdl=<id>&_wpdmkey=<key>) to an anonymous caller. Whether the FILE then "
    "streams could not be shown: in the lab fixture that URL returned HTTP 500 for the BYPASS and "
    "for the CORRECT password alike, so the test is inconclusive about delivery and no delivery "
    "claim is made. What is measured is that the access check is passed and a key is issued.\n"
    "  E2 full bypass - NO. A package with no password, or an empty password, is refused for "
    "filepass '' / '0' / 'anything'. The attacker cannot get in without a numerically equivalent "
    "value.\n"
    "  E3 type confusion via array - NO. filepass[]=a&filepass[]=b is refused.\n"
    "  E4 rate limiting - none observed (12 wrong attempts answered in 1.3s, no lockout). Recorded "
    "as context only: Wordfence lists 'endpoints without brute-force or rate limiting protections' "
    "as a common false positive, so it is not offered as impact.\n"
    "  E5 THE POINT - the same defect class is already FIXED in this same release, in "
    "src/MediaLibrary/MediaAccessControl.php:62, with a comment that names numeric type juggling "
    "explicitly. Measured side by side: the media endpoint grants '0100' and DENIES '100' and "
    "'1e2'; the package endpoint grants all three. So this is an incomplete fix, not an unnoticed "
    "risk.\n"
    "CHAINING - looked for a second stage and did not find one. The issued key is scoped to the "
    "single package id supplied; there is no request-selected user, no path component, and the "
    "response carries no other secret. It does not chain into account access or file traversal."
)

f = VerifiedFinding(
    plugin=SLUG,
    version=VER,
    file="src/__/Apply.php",
    line=389,
    vuln_class="auth_bypass",
    sink="loose_comparison",
    code='if ($filepass !== \'\' && $password == $filepass || substr_count($password, "[{$filepass}]") > 0) {',
    engines=["claude-manual"],
    agreement=True,
    guards=["none - wp_ajax_nopriv_, no nonce, no rate limit"],
    verdict="confirmed",
    confidence="high",
    rationale=(
        "wp_ajax_nopriv_wpdm_verify_file_pass (src/__/Apply.php:29) is unauthenticated and carries "
        "no nonce. Its handler compares the submitted password to the stored one with the LOOSE "
        "operator ==. In PHP 8 two numeric strings are still compared numerically, so a stored "
        "password of '0100' is satisfied by '100', '1e2', ' 100' and '100.0' - all measured "
        "against the lab. The correct password was granted and a plainly wrong one refused in the "
        "same run, so the controls hold.\n"
        "This is NOT a full authentication bypass: an attacker still needs a numerically "
        "equivalent value, and packages with no password are refused. Its significance is that "
        "the vendor already fixed this exact defect class in the same release for media "
        "(MediaAccessControl.php:62 uses (string) === (string) plus non-empty and private checks, "
        "with a comment naming numeric type juggling) and left the package path loose."
    ),
    severity_hint="low",
    diff=(
        "--- a/src/__/Apply.php\n"
        "+++ b/src/__/Apply.php\n"
        "@@ checkFilePassword() @@\n"
        "-        if ($filepass !== '' && $password == $filepass || substr_count($password, \"[{$filepass}]\") > 0) {\n"
        "+        if ($filepass !== '' && $password !== '' &&\n"
        "+            ( hash_equals( (string) $password, (string) $filepass )\n"
        "+              || substr_count( (string) $password, \"[{$filepass}]\" ) > 0 ) ) {\n"
        "   // matches the strict pattern the plugin already uses in\n"
        "   // src/MediaLibrary/MediaAccessControl.php:62\n"
    ),
    verification=[{
        "method": "engine3 dynamic PoC",
        "verdict": "confirmed",
        "evidence": (
            "Lab: WordPress 7.0.1 / PHP 8.3.32. Package 449 with __wpdm_fileinfo[449]['password'] "
            "= '0100'. Unauthenticated POST action=wpdm_verify_file_pass&actioninddlpvr=1&"
            "wpdmfileid=449&filepass=<x>, no cookies, no nonce:\n"
            "  '0100'          -> GRANTED (control: the feature works)\n"
            "  'totally-wrong' -> denied  (control: the check is real)\n"
            "  '100' / '1e2' / ' 100' / '100.0' -> ALL GRANTED, each returning "
            "downloadurl=/download/rt-protected-package/?wpdmdl=449&_wpdmkey=...\n"
            "Baseline: a bogus action with no session returns HTTP 400.\n"
            "Fixture note recorded honestly: the FIRST attempt used __wpdm_password, and the "
            "correct password was denied - because PackageController::metaData()'s allow-list "
            "(:1003-1015) does not include __wpdm_password, so the package-level branch is dead "
            "code in 3.3.67. The live path is __wpdm_fileinfo. The sanity control is what caught "
            "that; the first run's results were discarded."
        ),
    }, {
        "method": "escalation / chain (§I, §I-1)",
        "verdict": "bounded; incomplete-fix relationship established",
        "evidence": ESCALATION,
    }],
    dynamic={
        "verdict": "confirmed",
        "escalation_attempted": True,
        "evidence": "unauthenticated loose == on a download password; media twin already strict",
    },
    source="$_POST['filepass']",
)

print("record:", kb.record(f), "fingerprint:", f.fingerprint())
