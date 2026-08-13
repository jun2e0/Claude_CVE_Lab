# Vulnerability Scan Report — `multilingual-contact-form-7-with-polylang` v1.0.13

- Generated: 2026-08-13 02:01:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `605893b2f51a2ab00854dadf12b40489a70b2518f82e24412c2908cf6f710b4b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/MessagesTranslationManager.php:178` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/MessagesTranslationManager.php
+++ b/admin/MessagesTranslationManager.php
@@ -178 +178 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

## Cross-verified false positives

### ⚫ XSS — `admin/MessagesTranslationManager.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/MessagesTranslationManager.php
+++ b/admin/MessagesTranslationManager.php
@@ -119 +119 @@
+// FIX: esc_html( $delete_url )   /* or esc_attr / wp_kses_post depending on context */
 <a class="button" href="<?php echo $delete_url ?>" onclick="return confirm('<?php echo esc_html($delete_confirmation_text); ?>')">
```

---

```
======================================
Round Summary

Target:          multilingual-contact-form-7-with-polylang
Version:         1.0.13
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      printf(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
