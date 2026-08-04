# Vulnerability Scan Report — `payment-forms-for-paystack` v4.0.5

- Generated: 2026-08-04 00:10:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0e8e9857969739ed4b96ead08216d20407aceae235c48502184a68e8a7d8f219`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-confirm-payment.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:pff_paystack_confirm_payment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler confirm_payment() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-form-submit.php:88` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:pff_paystack_submit_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler submit_action() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-form-submit.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pff_paystack_submit_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax submit_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          payment-forms-for-paystack
Version:         4.0.5
Finding:         broken_access_control via unauth-ajax:pff_paystack_confirm_payment
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      pff_paystack_confirm_payment -> confirm_payment()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
