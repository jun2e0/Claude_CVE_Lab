# Vulnerability Scan Report — `ainbae-receipt-upload-for-woocommerce` v2.1.4

- Generated: 2026-09-16 05:54:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `87ec4eed3a154816d9db30bbbd7ca307314be2d46b1444408a285237d02870da`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ainbae-receipt-upload-for-woocommerce.php:1514` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ainbae_bacs_checkout_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler ainbae_bacs_ajax_checkout_upload() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `ainbae-receipt-upload-for-woocommerce.php:1520` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ainbae_bacs_ajax_checkout_upload is [PUBLIC | HIGH] with guard=ainbae_bacs_checkout_upload and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ainbae-receipt-upload-for-woocommerce
Version:         2.1.4
Finding:         broken_access_control via unauth-ajax:ainbae_bacs_checkout_upload
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      ainbae_bacs_checkout_upload -> ainbae_bacs_ajax_checkout_upload()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
