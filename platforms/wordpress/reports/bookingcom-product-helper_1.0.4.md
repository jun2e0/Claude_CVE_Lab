# Vulnerability Scan Report — `bookingcom-product-helper` v1.0.4

- Generated: 2026-08-17 09:50:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a6a12ed7c08440e6b20e5376d5790fb484102fdf8cc2ee3b8cac83a443e24a3a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `bookingcom-product-helper.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bookingcom-product-helper.php
+++ b/bookingcom-product-helper.php
@@ -210 +210 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		delete_option( wp_unslash( sanitize_key( 'booking_product_helper_shortname-' . $_GET['remove_widget_helper'] ) ) );
```

---

```
======================================
Round Summary

Target:          bookingcom-product-helper
Version:         1.0.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
