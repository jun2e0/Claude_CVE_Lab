import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb
from rt.verifier import VerifiedFinding

vf = VerifiedFinding(
    plugin="manual-image-crop", version="1.13",
    file="manual-image-crop.php", line=44,
    vuln_class="broken_access_control",
    sink="wp_ajax_mic_crop_image -> WP_Image_Editor::save (in-place attachment overwrite)",
    code="add_action('wp_ajax_mic_crop_image', 'mic_ajax_crop_image');",
    engines=["engine5", "engine1", "engine3"], agreement=3,
    guards=["cap:NONE", "nonce:NONE", "ownership:NONE"],
    verdict="confirmed", confidence=0.97,
    severity_hint="medium",
    rationale=(
        "n-day (fixed in 1.14). manual-image-crop <= 1.13 registers wp_ajax_mic_editor_window and "
        "wp_ajax_mic_crop_image with NO authorization primitive anywhere in the tree - grepping 1.13 "
        "for check_ajax_referer / current_user_can / wp_verify_nonce / is_user_logged_in returns "
        "zero hits. cropImage() (lib/ManualImageCrop.php:219) takes attachmentId from $_POST, loads "
        "that attachment and overwrites the generated size in place via WP_Image_Editor::save(). "
        "filterPostData() sanitises TYPES only (filter_var on attachmentId, an allowlist on "
        "editedSize) and authorises nothing. "
        "CONFIRMED DYNAMICALLY: subscriber user 113 - for whom current_user_can('edit_post',560) is "
        "false - rewrote admin-owned attachment 560's thumbnail from 1090 bytes "
        "md5=126c0f5cb3908d9897ac00ec9e614d5e to 348 bytes md5=69e29938ff6fa5cbf02d03887f26645a "
        "using a cookie and no nonce. Unauthenticated returns '0', so a login is genuinely required. "
        "Found by engine 5: 1.14 SILENTLY added the whole authorization layer and its changelog does "
        "not mention security."
    ),
    diff="",
)

ctx = {
    "installs": 8000,
    "cvss": "6.5",
    "cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "cwe": "CWE-862 Missing Authorization",
    "venue": ("WPScan only (Patchstack OUT: closest accepted type is BAC which requires reaching a "
              "sensitive object - this reaches image files - and Patchstack wants the LATEST version "
              "while this is fixed in 1.14; Wordfence OUT: 8,000 < 50,000)"),
    "precondition": "plugin <=1.13 active (default state, no configuration) + any logged-in account",
    "dynamic": {
        "confirmed": True,
        "escalation_attempted": True,
        "escalation_result": (
            "CHAINING (protocol I). Traced the primitive to its limits; all probed in the lab:\n"
            "  (a) WORKS - mass destruction. Walking attachment ids x editedSize in "
            "(thumbnail,medium,medium_large) reduced every generated size of attachments 560 and 561 "
            "to an identical 348-byte 8x8 crop. Non-existent ids return an empty body, so no prior "
            "knowledge of the media library is needed - the whole id range can be walked.\n"
            "  (b) DOES NOT WORK - full-size original. editedSize must be a registered intermediate "
            "size and 'full' is not one: returns {\"status\":\"error\",\"message\":\"wrong "
            "dimensions\"}. Originals survive, so an admin can wp media regenerate. This is what "
            "keeps the finding at I:H/A:N rather than anything higher.\n"
            "  (c) DOES NOT WORK - path traversal. editedSize='../../../../evil' hits the same "
            "allowlist rejection.\n"
            "  (d) DOES NOT WORK - arbitrary content / webshell. WP_Image_Editor re-encodes from the "
            "existing source, so the attacker cannot choose output pixels or smuggle a polyglot. "
            "Destruction by cropping, not upload.\n"
            "  (e) DOES NOT WORK - memory DoS. dst_w/dst_h are min()'d against the registered size.\n"
            "  (f) DOES NOT WORK - unauthenticated reach. Actions are wp_ajax_ only, not nopriv; "
            "unauthenticated requests return '0'.\n"
            "  (g) WEAK - mic_editor_window discloses an attachment's upload paths to a subscriber, "
            "but WP upload URLs are normally public, so this is NOT claimed as a leak and C is scored "
            "N rather than L.\n"
            "  No privilege gain: nothing in these paths touches users, roles or options."
        ),
    },
    "verification": [
        {"method": "engine5 version diff + engine3 dynamic + escalation/chain",
         "note": "1.13 vs 1.14 diff showed the authz layer added silently; subscriber overwrote "
                 "admin-owned attachment 560 (md5 changed); unauth='0'; boundary "
                 "current_user_can('edit_post',560)=false; full-size and traversal both refused"},
    ],
}

res = kb.promote(vf, ctx)
print("promote ->", res)
