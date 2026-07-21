# Vulnerability Scan Report — `woo-checkout-regsiter-field-editor` v2.5.4

- Generated: 2026-07-19 08:07:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fb614123d4c384f1eb5d774432e192eb93ce68dc4c802b56f3ace8574a72dddd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/class-jwcfe-admin.php:254` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-jwcfe-admin.php
+++ b/admin/class-jwcfe-admin.php
@@ -254 +254 @@
+// FIX: esc_html( $attributes_dropdown )   /* or esc_attr / wp_kses_post depending on context */
 echo $attributes_dropdown;
```

---

```
======================================
Round Summary

Target:          woo-checkout-regsiter-field-editor
Version:         2.5.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $attributes_dropdown;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
