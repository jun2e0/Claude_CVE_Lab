# Vulnerability Scan Report — `show-all-pages-url` v2.4.2

- Generated: 2026-07-27 02:53:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b882dce27059ff7b5745b3ad6a4be1088920de55670ffd966eb6aa993b0748ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |

## Findings (candidates / confirmed)

### 🟡 XSS — `include/custom-pages-type.php:529` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/custom-pages-type.php
+++ b/include/custom-pages-type.php
@@ -529 +529 @@
+// FIX: esc_html( $query_output )   /* or esc_attr / wp_kses_post depending on context */
 echo $query_output;
```

### 🟡 XSS — `include/structure-output.php:722` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/structure-output.php
+++ b/include/structure-output.php
@@ -722 +722 @@
+// FIX: esc_html( $full_count )   /* or esc_attr / wp_kses_post depending on context */
 echo "<h2>Total pages on site: <b>" . $full_count . " Pages</b></h2>";
```

### 🟡 XSS — `include/structure-output.php:727` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/structure-output.php
+++ b/include/structure-output.php
@@ -727 +727 @@
+// FIX: esc_html( $woocommerce_products_count )   /* or esc_attr / wp_kses_post depending on context */
 echo "<small><b>Woocommerce: </b>" . $woocommerce_products_count . " Products + " . $woocommerce_categories_count . " Categories + " . $woocommerce_tags_count . " Tags" . $search_output . "</small>";
```

### 🟡 XSS — `include/structure-output.php:731` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/structure-output.php
+++ b/include/structure-output.php
@@ -731 +731 @@
+// FIX: esc_html( $query_output )   /* or esc_attr / wp_kses_post depending on context */
 echo $query_output;
```

### 🟡 XSS — `include/structure-output.php:794` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/structure-output.php
+++ b/include/structure-output.php
@@ -794 +794 @@
+// FIX: esc_html( $menu_output )   /* or esc_attr / wp_kses_post depending on context */
 echo $menu_output;
```

---

```
======================================
Round Summary

Target:          show-all-pages-url
Version:         2.4.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo $query_output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
