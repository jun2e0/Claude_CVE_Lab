# Vulnerability Scan Report — `upi-qr-code-payment-for-woocommerce` v1.6.3

- Generated: 2026-08-18 07:59:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d1d12e0b647faa3229324bae2f200df008d2677d53a612fef946953566abc33d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-payment.php:106` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:upiwc-payment`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-wc-api handler capture_payment() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['upiwc_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/class-payment.php:801` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in capture_payment (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-payment.php:837` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler capture_payment is [PUBLIC | HIGH] with guard=upiwc_ and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          upi-qr-code-payment-for-woocommerce
Version:         1.6.3
Finding:         broken_access_control via unauth-wc-api:upiwc-payment
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      upiwc-payment -> capture_payment()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
