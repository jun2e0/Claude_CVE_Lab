# Vulnerability Scan Report — `convertkit` v3.3.6

- Generated: 2026-07-26 04:23:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2ce6e5c7eeeac1cb0be54f013a941997d53b94e64de3cf87c17b446f8c609834`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/section/class-convertkit-admin-section-form-entries.php:286` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/section/class-convertkit-admin-section-form-entries.php
+++ b/admin/section/class-convertkit-admin-section-form-entries.php
@@ -286 +286 @@
+// FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
 echo $csv; // phpcs:ignore WordPress.Security.EscapeOutput
```

---

```
======================================
Round Summary

Target:          convertkit
Version:         3.3.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $csv; // phpcs:ignore WordPress.Security.EscapeOutput
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
