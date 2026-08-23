# bus-ticket-booking-with-seat-reservation v5.9.2 — CANDIDATE (UNAUTH booking state tamper)
## FINDING 1: unauthenticated arbitrary booking status manipulation
CLASS: Broken Access Control / order-state tampering (mVDP IN)
Entry: inc/standalone/WBTM_Standalone_Payment.php:33 add_action('init',handle_payment_return); body 566-618. UNAUTH (init, no nonce/token/login).
Tainted: $_GET booking_id (absint, sequential enumerable post id) + wbtm_payment_cancel|wbtm_payment_return + gateway. Return/cancel URLs (~500-512) have NO nonce/token.
Sink: mark_group_status() :806 -> update_post_meta wbtm_order_status for all posts in group + status emails.
 1a CANCEL any incl PAID: cancel branch 589-592 runs BEFORE PAID_STATUSES check 595; mark_group_status no paid guard.
    curl 'site/?booking_id=1234&wbtm_payment_cancel=1' -> victim paid booking -> cancelled, seats released, email. Loop=mass cancel.
 1b force-confirm unpaid: WBTM_Offline_Gateway::verify_payment() gateways/WBTM_Offline_Gateway.php:27 return true;
    ?booking_id=1235&wbtm_payment_return=1&gateway=offline -> pending -> on-hold (paid status) w/o payment. gateway=real -> failed (DoS).
Caveat: inc/standalone/ loads only when Pro inactive (WBTM_Dependencies.php:71); needs standalone + Offline gateway config (supported free config).
Confidence HIGH code-path, MEDIUM impact (config-dependent). Fix: gate handle_payment_return on can_checkout_group + move PAID_STATUSES above cancel.
## Cleared FPs: REST 4 unauth routes hardened (validate_bus, rate-limit, public data); My-Account IDOR ownership-checked (642/786);
  ajax_checkout_pay nonce+can_checkout_group+hash_equals; seat hold per-visitor token; standalone auth role=subscriber hardcoded;
  admin authz=8 all nonce+cap; SQL prepared (IN uses absint); POI safe_unserialize allowed_classes=>false; price re-derived server-side.
  Minor: WBTM_Standalone_Confirmation::render shows trip/route/total for any booking_id, no PII (low, likely not eligible).
STATUS: hold for dynamic confirm (needs standalone-mode lab config).
