# Vulnerability Scan Report — `product-code-for-woocommerce` v1.5.11

- Generated: 2026-07-17 11:37:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8e041daadf5c2849f0ba4057bdcfa3365fdaee41441b7a458edbfc0096303374`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-pcfw-admin-settings.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:product_code_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-pcfw-admin-settings.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:product_code_review_clicked`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review_clicked() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-pcfw-services.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:product_code`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_get_product_code() reads/renders post content or meta with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          product-code-for-woocommerce
Version:         1.5.11
Finding:         broken_access_control via authed-ajax:product_code_dismiss_notice
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_product_code_dismiss_notice -> dismiss_notice()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
