# Vulnerability Scan Report — `planet-pay-payment` v5.2.18

- Generated: 2026-08-23 04:00:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b954f440a7b9f96181158f3c9b4fe7f04a306bab17f87363a316c20942ec7769`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `planet-pay-payment.php:504` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:planetpay_check_payment_status`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler planetpay_check_payment_status_ajax_handler() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['planetpay_check_status'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `planet-pay-payment.php:622` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:planetpay_process_payment`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler planetpay_process_payment() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['order_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `planet-pay-payment.php:503` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:planetpay_check_payment_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax planetpay_check_payment_status_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          planet-pay-payment
Version:         5.2.18
Finding:         broken_access_control via unauth-ajax:planetpay_check_payment_status
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      planetpay_check_payment_status -> planetpay_check_payment_status_ajax_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
