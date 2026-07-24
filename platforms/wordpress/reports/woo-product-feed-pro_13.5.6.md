# Vulnerability Scan Report — `woo-product-feed-pro` v13.5.6

- Generated: 2026-07-24 12:21:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ce155e02a51cff0f71afefec1aebabd15a0a9e7be27e1e6a22eaa77d2d8a02c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 7 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/Marketing.php:266` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfp_close_marketing_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax close_marketing_page() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/Product_Feed_Admin.php:698` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adt_feed_action_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_delete_product_feed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/Product_Feed_Admin.php:703` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adt_process_bulk_feed_actions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_process_bulk_feed_actions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/WP_Admin.php:939` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adt_pfp_update_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_adt_pfp_update_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/WP_Admin.php:940` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woosea_getelite_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_get_elite_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/WP_Admin.php:945` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adt_use_legacy_filters_and_rules`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_use_legacy_filters_and_rules() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/WP_Admin.php:946` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adt_fix_duplicate_feed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_fix_duplicate_feed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-product-feed-pro
Version:         13.5.6
Finding:         broken_access_control via authed-ajax:pfp_close_marketing_page
Status:          authz_review
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_pfp_close_marketing_page -> close_marketing_page()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
