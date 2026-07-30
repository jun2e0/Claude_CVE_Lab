"""Round 2026-07-30 #3 - rulings for the 7 candidates the file-level table missed."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

RULINGS = [
    ("wp-user-avatar", "src/Functions/GlobalFunctions.php", 1235,
     "wp-user-avatar: ppress_clear_error_log() unlinks PPRESS_ERROR_LOG_FOLDER . \"{$type}-{$token}.log\" "
     "where $type is a literal from the two internal callers ('debug'/'error') and $token is the "
     "server-side ppress_debug_log_token option. No request value reaches the path."),
    ("wp-user-avatar", "src/Functions/GlobalFunctions.php", 1701,
     "wp-user-avatar: ppress_clean($var, $callback = 'sanitize_textarea_field') - the callback is a "
     "DEFAULT PARAMETER supplied by internal callers, never request data (protocol G-3: only the "
     "argument may be tainted)."),
    ("wp-user-avatar", "src/Functions/custom-settings-api.php", 300,
     "wp-user-avatar: call_user_func($sanitize_callable, ...) where $sanitize_callable comes from the "
     "wp_cspa_sanitize_callback filter whose default is [self::class,'sanitize_data']; the path is the "
     "manage_options settings-save screen. Callback is not request-controlled."),
    ("wp-user-avatar", "src/Membership/Controllers/CheckoutController.php", 32,
     "wp-user-avatar: these nopriv registrations are the intended public membership checkout API; every "
     "handler starts with check_ajax_referer (process_checkout:223, apply_discount:127, "
     "remove_discount:192, update_order_review:471, contextual_state_field:51) and account creation "
     "goes through wp_insert_user with a fixed $valid_userdata_fields allowlist, so no role can be "
     "injected (CheckoutTrait.php:350-392)."),
    ("wp-user-avatar", "src/Membership/Controllers/FrontendController.php", 180,
     "wp-user-avatar: setcookie('NO_CACHE', ...) only runs when $_ENV['PANTHEON_ENVIRONMENT'] is set, "
     "and PHP's setcookie() rejects CR/LF in the domain, so the HTTP_HOST-derived domain cannot inject "
     "a header. Hygiene nit at most, not header injection."),
    ("wp-user-avatar", "src/Membership/PaymentMethods/Stripe/Stripe.php", 1031,
     "wp-user-avatar: the callable is looked up from the plugin's hardcoded webhook handler map and "
     "gated by in_array($event['type'], array_keys($webhooks)) - an allowlist, not a request-supplied "
     "callback."),
    ("wp-user-avatar", "src/Themes/DragDrop/AbstractMemberDirectoryTheme.php", 409,
     "wp-user-avatar: the unescaped echo prints get_sort_field_label($default_sort_field), i.e. a label "
     "from the admin-configured member-directory field list; the request-derived part of that markup "
     "goes through esc_url(add_query_arg(...)). No visitor-controlled value reaches the sink."),
]

for target, file, line, reason in RULINGS:
    print(kb.mark_manual_fp(target, file, line, reason), target, f"{file}:{line}")
