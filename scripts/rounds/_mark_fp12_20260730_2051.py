"""Round 3 (2026-07-30 20:51) manual FP batch — everything except the confirmed finding."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

WPDM_ADMIN = (
    "download-manager admin surface. src/Admin/Menu/* and src/Admin/views/* are the plugin's "
    "settings, packages, categories and email-template screens; their AJAX handlers route through "
    "__::isAuthentic(<nonce>, WPDM_PRI_NONCE, 'manage_options') - e.g. "
    "UserController::updateUserStatus (src/User/UserController.php:148), which engine4 reported as "
    "'writes state with no capability check' only because the guard lives in that helper rather "
    "than inline. Administrator-level, i.e. PR:H."
)

WPDM_LOGIN = (
    "src/User/Login.php is the plugin's frontend login/reset form. The 'auth_bypass' hits are the "
    "wp_signon() path: the auth cookie is set only after wp_signon() returns a WP_User rather than "
    "a WP_Error, and the handler throttles at 30 attempts per session. The password-reset branch "
    "additionally rate-limits to one request per 60 seconds and encrypts the login before echoing "
    "it. No comparison shortcut and no user id taken from the request."
)

WPDM_PUBLIC_RENDER = (
    "Unauthenticated but read-only rendering of plugin markup: Apply::showLockOptions "
    "(src/__/Apply.php:493) echoes WPDM()->package->downloadLink() for an int-cast id - that is "
    "the lock/password form a visitor is meant to see - and PublicProfile::menuContent dispatches "
    "on an ARRAY KEY into $this->profile_menu, so an unknown key errors rather than reaching an "
    "arbitrary callable. Its two callbacks render package listings.\n"
    "One small real issue recorded rather than submitted: PublicProfile::favourites() reads "
    "get_user_meta( wpdm_query_var('__pu','int'), '__wpdm_favs' ) - the user id comes from the "
    "request, so an anonymous caller can list ANOTHER user's favourite downloads. That is an IDOR, "
    "but the disclosed data is a list of public package ids, which is below every venue's bar "
    "(Wordfence: 'missing authorization without a consequential C/I/A impact'; Patchstack: PII "
    "leakage alone is mVDP only).\n"
    "PublicProfile::downloads() passes Crypt::decrypt($_REQUEST['__scp']) straight into the "
    "packages shortcode args, which would be serious if the blob were forgeable - it is not: "
    "Crypt uses a 256-character per-site key from random_bytes (src/__/Crypt.php:513) and decodes "
    "with json_decode, not unserialize, so there is no object injection either."
)

WPDM_FILE = (
    "src/Admin/Menu/Packages.php and src/__/FileSystem.php - the package file browser/uploader on "
    "the admin screen, behind the WPDM_PRI_NONCE + manage_options helper. "
    "src/AssetManager/AssetManager.php:526 resolves asset paths from the plugin's own registry."
)

WPDM_MEDIA_FIXED = (
    "src/MediaLibrary/MediaAccessControl.php:22 - makeMediaPass IS unauthenticated, and in 3.2.82 "
    "it carried the same loose == that this round's confirmed finding is about. In 3.3.67 it is "
    "FIXED: $private && $password !== '' && (string) $password === (string) "
    "wpdm_query_var('__pswd'), with a comment naming numeric type juggling. Measured in the lab: "
    "it grants '0100' and denies '100' and '1e2'. This record is the control that proves the "
    "package path (finding ca03ace74b834075) is an incomplete fix."
)

WPDM_MISC = (
    "Remaining hits are plugin-generated output and plugin-owned data: maybe_unserialize over the "
    "plugin's own package/category meta, Session/EditProfile headers built from plugin values, and "
    "admin-screen markup. EditProfile's 'privilege_escalation' hit writes only "
    "$pfile_data['ID'] = $current_user->ID - the profile being edited is always the caller's own, "
    "and no role or capability key is ever placed in the array passed to wp_update_user()."
)

GETGENIE = (
    "app/Api/RoleManagement.php registers two routes with permission_callback => '__return_true', "
    "but BOTH callbacks open with wp_verify_nonce($request->get_header('X-WP-Nonce'), 'wp_rest') "
    "followed by ! is_user_logged_in() || ! current_user_can('manage_options') -> 'Access denied'. "
    "The guard is in the body rather than the callback, which is why engine4 tagged it "
    "'rest-open', but the effective requirement is administrator."
)

SWEEP_CLEAN = (
    "Entry-point sweep found no unauthenticated state-changing handler; no candidates were raised "
    "by any engine."
)

BY_FILE = {
    "src/Admin/": WPDM_ADMIN,
    "src/User/Login.php": WPDM_LOGIN,
    "src/User/PublicProfile.php": WPDM_PUBLIC_RENDER,
    "src/__/Apply.php": WPDM_PUBLIC_RENDER,
    "src/MediaLibrary/": WPDM_MEDIA_FIXED,
    "src/AssetManager/": WPDM_FILE,
    "src/__/FileSystem.php": WPDM_FILE,
    "src/User/EditProfile.php": WPDM_MISC,
    "src/User/UserController.php": WPDM_ADMIN,
    "src/Package/": WPDM_MISC,
    "src/__/Session.php": WPDM_MISC,
}

ok = 0
for e in list(kb.load_findings()):
    t = e.get("target")
    if t == "download-manager":
        if e.get("status") == "Confirmed":
            continue
        f = e.get("file") or ""
        reason = WPDM_MISC
        for prefix, r in BY_FILE.items():
            if f.startswith(prefix):
                reason = r
                break
        if kb.mark_manual_fp(t, f, e.get("line"), reason) != "not_found":
            ok += 1
    elif t == "getgenie":
        if kb.mark_manual_fp(t, e.get("file"), e.get("line"), GETGENIE) != "not_found":
            ok += 1
    elif t in ("blogvault-real-time-backup", "colorlib-login-customizer", "malcare-security"):
        if kb.mark_manual_fp(t, e.get("file"), e.get("line"), SWEEP_CLEAN) != "not_found":
            ok += 1

print(f"marked {ok} manual FP(s)")
