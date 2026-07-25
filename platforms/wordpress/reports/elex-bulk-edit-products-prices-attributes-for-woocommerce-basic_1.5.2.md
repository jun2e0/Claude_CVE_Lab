# Vulnerability Scan Report — `elex-bulk-edit-products-prices-attributes-for-woocommerce-basic` v1.5.2

- Generated: 2026-07-25 02:04:38Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `7cc9376118c9fd05979bb5b75b069fd336baa0e42aee47ba6957744cdc7f4896`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elex-ajax-apifunctions.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eh_bep_clear_products`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_bep_clear_all_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elex-ajax-apifunctions.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eh_bep_update_products`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_bep_update_product_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elex-ajax-apifunctions.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eh_bulk_edit_display_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_bep_display_count_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elex-ajax-apifunctions.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elex_bep_update_checked_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_bep_update_checked_status_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          elex-bulk-edit-products-prices-attributes-for-woocommerce-basic
Version:         1.5.2
Finding:         broken_access_control via authed-ajax:eh_bep_clear_products
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_eh_bep_clear_products -> elex_bep_clear_all_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
