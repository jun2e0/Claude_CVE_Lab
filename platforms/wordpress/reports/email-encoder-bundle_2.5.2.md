# Vulnerability Scan Report — `email-encoder-bundle` v2.5.2

- Generated: 2026-07-30 01:35:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `013d90ec9241a19447510e7f18a8980aebf50a0208f63142e8b574581777a3a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `core/includes/classes/class-email-encoder-bundle-ajax.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/classes/class-email-encoder-bundle-ajax.php
+++ b/core/includes/classes/class-email-encoder-bundle-ajax.php
@@ -94 +94 @@
+// FIX: esc_html( $link )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters('eeb/ajax/encoder_form_response', $link);
```

### ⚫ XSS — `src/Front/DisplayEmailImage.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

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
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
