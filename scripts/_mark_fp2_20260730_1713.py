"""Second manual-FP batch for the 2026-07-30 50k-200k round.

One guard read can legitimately close many candidates when they all sit behind
it - but the guard has to be traced to its minting site, not assumed. That is
what was done here for embedpress.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

EMBEDPRESS_SETTINGS = (
    "EmbedpressSettings::save_settings requires wp_verify_nonce($_POST['ep_settings_nonce'], "
    "'ep_settings_nonce'). Traced where that nonce is minted: wp_nonce_field(...) at "
    "EmbedpressSettings.php:373, which only renders inside the plugin's own settings screen, and "
    "the sibling AJAX nonces (embedpress_ajax_nonce, embedpress_elements_action) are localized "
    "onto the 'embedpress-admin' handle in LocalizationManager::setup_settings_localization - "
    "admin-only. The frontend object embedpressFrontendData carries different actions (ep_nonce, "
    "wp_rest), so a Subscriber cannot mint or scrape a usable ep_settings_nonce and WP nonces are "
    "user-bound. Checked deliberately because the same shape INVERTS into a real finding when the "
    "nonce is printed publicly - which is exactly what happened in wp-google-map-plugin this same "
    "round (fc-call-nonce on every frontend page).\n"
    "Residual hardening gap, reported to the vendor but not a vulnerability on its own: "
    "save_settings is hooked to 'init' (not admin_init) and carries no current_user_can() at all, "
    "so the nonce is the only thing standing between any request and the option write."
)

lines = [123, 173, 182, 217, 449, 478, 500, 516, 531, 542, 555, 573, 593, 651, 805, 888, 944]

ok = miss = 0
for line in lines:
    r = kb.mark_manual_fp("embedpress", "EmbedPress/Ends/Back/Settings/EmbedpressSettings.php",
                          line, EMBEDPRESS_SETTINGS)
    if r == "not_found":
        miss += 1
        print(f"  not_found: embedpress EmbedpressSettings.php:{line}")
    else:
        ok += 1

# wp-2fa: the passkey sign-in path, read end to end this round.
r = kb.mark_manual_fp(
    "wp-2fa", "includes/classes/Admin/Methods/passkeys/class-ajax-passkeys.php", 188,
    "wp_set_auth_cookie() here is NOT an auth bypass. It is only reached after "
    "Web_Authn::process_get() returns, and every failure path in that method throws a "
    "Web_Authn_Exception - including 'invalid signature' at class-web-authn.php:536, which fires "
    "when _verify_signature() rejects the assertion against the stored public key, plus separate "
    "throws for a wrong challenge, wrong origin, wrong rpId hash and a replayed signature "
    "counter. signin_response catches \\Exception and returns 'Authentication failed'. The "
    "challenge itself is a one-shot transient deleted before verification. Checked because "
    "wp_set_auth_cookie on an unauthenticated (nopriv) endpoint is the top Wordfence "
    "High-Threat shape - here it is a correctly implemented WebAuthn login.")
if r == "not_found":
    print("  not_found: wp-2fa class-ajax-passkeys.php:188")
else:
    ok += 1

print(f"marked {ok} manual FP(s); {miss} not found")
