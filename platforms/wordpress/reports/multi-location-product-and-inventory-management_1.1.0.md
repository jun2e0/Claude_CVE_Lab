# Vulnerability Scan Report — `multi-location-product-and-inventory-management` v1.1.0

- Generated: 2026-07-18 01:58:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eae93b3f56f5dfa9a54b336c07d656451a2e49f8bfe32d2d95ea293db99d6d2e`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `multi-location-product-and-inventory-management.php:4321` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mulopimfwc_delete_user_location`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax mulopimfwc_delete_user_location() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/stock-central.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/stock-central.php
+++ b/admin/stock-central.php
@@ -63 +63 @@
+                // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="page" value="<?php echo isset($_REQUEST['page']) ? esc_attr(sanitize_text_field(wp_unslash($_REQUEST['page']))) : 'location-stock-management'; ?>" />
```

---

```
======================================
Round Summary

Target:          multi-location-product-and-inventory-management
Version:         1.1.0
Finding:         broken_access_control via authed-ajax:mulopimfwc_delete_user_location
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_mulopimfwc_delete_user_location -> mulopimfwc_delete_user_location()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
