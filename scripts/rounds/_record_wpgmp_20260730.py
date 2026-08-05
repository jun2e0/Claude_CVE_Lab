"""Record the two engine-1 confirmations for wp-google-map-plugin 4.9.6.

Defect 1 (the LFI chain) had NO scanner candidate - engine0/1b/2/4 all missed it,
because the include sits two calls away from the entry point and its argument is
assembled from an explode() of $_GET['page']. It is created here as a new record.

Defect 2 already existed as candidate 8ea774b89591e0a7 (options_write); it is
promoted with the dynamic evidence.

Both carry the escalation/chaining conclusion the round gate requires.
Note: kb.apply_dynamic() keys off dyn['verdict'] - not 'status'.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb                       # noqa: E402
from rt.verifier import VerifiedFinding  # noqa: E402

SLUG, VER = "wp-google-map-plugin", "4.9.6"

ESCALATION = (
    "RAISED: the include does not need an attacker-uploaded file. Pointing it at the "
    "plugin's own admin views renders them for a Subscriber - page=wpgmp_manage_settings "
    "returned 35,949 bytes containing the site's Google Maps API key (planted marker "
    "AIzaSyRT-LAB-SECRET-MAPS-KEY), and the manage/form/import location views returned "
    "9,102 / 18,099 / 7,478 bytes of stored location data. That makes this a self-contained "
    "secret disclosure, not merely a file-include primitive.\n"
    "REJECTED 1 (RCE with no local file): allow_url_include is off; a remote include returned "
    "a fatal, so there is no remote-code path.\n"
    "REJECTED 2 (model-method gadget): Flippercode_Core_Controller::do_action() also dispatches "
    "$_POST['operation'] onto the model object, but wpgmp_ajax_call has already spent that same "
    "parameter on wpgmp_processor, so the two gadgets cannot be combined in one request - "
    "operation=delete returned 500, not a delete.\n"
    "NOT REACHED: unauthenticated. wpgmp_ajax_call has no nopriv registration (400 when logged "
    "out). The two nopriv routes that do exist (wpgmp_temp_access_ajax, "
    "wpgmp_submit_uninstall_reason_action) reach a missing class / missing method and fatal "
    "(500) - an unauthenticated error condition only.\n"
    "RCE stays conditional: a Subscriber cannot upload_files, so running attacker PHP needs a "
    "second vector on the site. Scored on what was demonstrated, not on the ceiling."
)

# --------------------------------------------------------------- defect 1: LFI
lfi = VerifiedFinding(
    plugin=SLUG,
    version=VER,
    file="core/class.controller.php",
    line=115,
    vuln_class="lfi",
    sink="include",
    code='return include $this->modulePath . "{$this->entity}/views/" . $view;',
    engines=["claude-manual"],
    agreement=True,
    guards=["nonce:fc-call-nonce (public - printed on every frontend page)"],
    verdict="confirmed",
    confidence="high",
    rationale=(
        "wp_ajax_wpgmp_ajax_call calls $this->$operation($_POST) with no capability check; "
        "operation=wpgmp_processor then builds both the entity and the view name from "
        "explode('_', sanitize_text_field($_GET['page'])) and passes them to "
        "Flippercode_Core_Controller::display(), which include()s "
        "modules/{entity}/views/{view}.php. sanitize_text_field does not remove '../'. "
        "The only gate is check_ajax_referer('fc-call-nonce'), and that nonce is emitted into "
        "wpgmp_local on EVERY frontend page by WPGMP_Helper::wpgmp_register_map_assets, so any "
        "authenticated user - Subscriber included - can read it and use it."
    ),
    severity_hint="high",
    diff=(
        "--- a/wp-google-map-plugin.php\n"
        "+++ b/wp-google-map-plugin.php\n"
        "@@ wpgmp_ajax_call @@\n"
        "+\t\t\tif ( ! current_user_can( 'manage_options' ) ) { wp_send_json_error( '', 403 ); }\n"
        "+\t\t\t$allowed = array( 'wpgmp_processor' );   // and gate wpgmp_processor itself\n"
        "+\t\t\tif ( ! in_array( $operation, $allowed, true ) ) { wp_send_json_error( '', 400 ); }\n"
        "--- a/core/class.controller.php\n"
        "+++ b/core/class.controller.php\n"
        "@@ display() @@\n"
        "+\t\t\t$view = basename( $view );            // strip any path component\n"
        "+\t\t\t$this->entity = basename( $this->entity );\n"
    ),
    verification=[{
        "method": "engine3 dynamic PoC",
        "verdict": "confirmed",
        "evidence": (
            "Subscriber rt_sub_wpgmp (manage_options:no, edit_posts:no) scraped fc-call-nonce "
            "from the public home page, then POSTed "
            "admin-ajax.php?page=wpgmp_../../../../../../../../../tmp/rtlfimarker_location with "
            "action=wpgmp_ajax_call&operation=wpgmp_processor -> HTTP 200, body "
            "'RT-LFI-MARKER-EXECUTED uid=85 file=/tmp/rtlfimarker.php'. Controls: wrong nonce -> "
            "403 '-1'; logged out -> 400 (route is not nopriv)."
        ),
    }, {
        "method": "escalation / chain (DIAGNOSIS_PROTOCOL §I-1, §I-2)",
        "verdict": "impact raised; two hypotheses rejected by measurement",
        "evidence": ESCALATION,
    }],
    dynamic={
        "verdict": "confirmed",
        "escalation_attempted": True,
        "evidence": "chain: public nonce -> uncapped method dispatch -> path-controlled include",
    },
    source="$_GET['page'] / $_POST['operation']",
)

print("defect1 lfi record:", kb.record(lfi), "fingerprint:", lfi.fingerprint())

# ------------------------------------------- defect 2: unauthorised option write
dyn2 = {
    "verdict": "confirmed",
    "escalation_attempted": True,
    "method": "engine3 dynamic PoC + chain, vendor host intercepted",
    "evidence": (
        "add_action('wp_ajax_check_products_updates') registers the handler with NO nonce and NO "
        "capability check. Subscriber rt_sub_wpgmp POSTed action=check_products_updates with "
        "productslug=rtpwned / ../../evil / siteurl and each created the option "
        "'<slug>_latest_version' holding the serialized upstream payload (HTTP 200). Logged out "
        "-> 400, so the defect is authenticated (Subscriber) only.\n"
        "CHAINING: the option NAME is attacker-controlled but the fixed '_latest_version' suffix "
        "means core switches such as users_can_register / default_role cannot be reached, so this "
        "does NOT chain into privilege escalation - checked, not assumed. What remains is "
        "unauthorised option creation plus a forced outbound request, and a second bug in the "
        "same handler: $response['body'] is dereferenced BEFORE is_wp_error($response), so when "
        "the vendor is unreachable a Subscriber can force a PHP fatal (measured: HTTP 500).\n"
        "SCOPE NOTE: this path calls the vendor via wp_remote_post. One probe left the lab before "
        "the host was blocked; afterwards www.flippercode.com and weplugins.com were pinned to "
        "127.0.0.1 and a pre_http_request mu-plugin returned a canned response, so the three "
        "measured writes contacted nothing."
    ),
}
print("defect2 options_write:", kb.apply_dynamic("8ea774b89591e0a7", dyn2))
