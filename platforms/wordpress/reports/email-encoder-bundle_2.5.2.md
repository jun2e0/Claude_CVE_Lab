# Vulnerability Scan Report — `email-encoder-bundle` v2.5.2

- Generated: 2026-07-29 04:59:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `013d90ec9241a19447510e7f18a8980aebf50a0208f63142e8b574581777a3a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `core/includes/classes/class-email-encoder-bundle-ajax.php:94` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/classes/class-email-encoder-bundle-ajax.php
+++ b/core/includes/classes/class-email-encoder-bundle-ajax.php
@@ -94 +94 @@
+// FIX: esc_html( $link )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters('eeb/ajax/encoder_form_response', $link);
```

### 🟡 XSS — `src/Front/DisplayEmailImage.php:51` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Front/DisplayEmailImage.php
+++ b/src/Front/DisplayEmailImage.php
@@ -51 +51 @@
+// FIX: esc_html( $image )   /* or esc_attr / wp_kses_post depending on context */
 echo $image;
```

---

```
======================================
Round Summary

Target:          email-encoder-bundle
Version:         2.5.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo apply_filters('eeb/ajax/encoder_form_response', $link);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
