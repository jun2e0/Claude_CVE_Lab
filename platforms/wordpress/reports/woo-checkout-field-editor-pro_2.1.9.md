# Vulnerability Scan Report — `woo-checkout-field-editor-pro` v2.1.9

- Generated: 2026-07-23 01:41:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8285b11bf1a95614e9a628937ade0d2fbaef41d37e48a32d0a19ee3fead45e2c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-thwcfd.php:106` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:thwcfd_deactivation_reason`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax thwcfd_deactivation_reason() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-thwcfd-admin-settings-block-fields.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwcfd-admin-settings-block-fields.php
+++ b/admin/class-thwcfd-admin-settings-block-fields.php
@@ -72 +72 @@
+            // FIX: esc_html( $section )   /* or esc_attr / wp_kses_post depending on context */
             <button type="button" class="button button-primary" onclick="thwcfdOpenNewFieldForm('<?php echo esc_js($section); ?>', 'block')">+ <?php esc_html_e( 'Add field', 'woo-checkout-field-editor-pro' ); ?></button>
```

---

```
======================================
Round Summary

Target:          woo-checkout-field-editor-pro
Version:         2.1.9
Finding:         broken_access_control via authed-ajax:thwcfd_deactivation_reason
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_thwcfd_deactivation_reason -> thwcfd_deactivation_reason()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
