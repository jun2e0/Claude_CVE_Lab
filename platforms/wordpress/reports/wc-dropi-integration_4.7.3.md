# Vulnerability Scan Report — `wc-dropi-integration` v4.7.3

- Generated: 2026-07-25 05:14:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf23c6b1c5dd640aab3d38e3f370a41fbd60139ac60a1ce5f0347a059e9b6700`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `clasess/tables/Product_List.php:495` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/clasess/tables/Product_List.php
+++ b/clasess/tables/Product_List.php
@@ -495 +495 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 XSS — `clasess/tables/Product_List.php:526` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/clasess/tables/Product_List.php
+++ b/clasess/tables/Product_List.php
@@ -526 +526 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

## Cross-verified false positives

### ⚫ XSS — `clasess/views/Products.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/clasess/views/Products.php
+++ b/clasess/views/Products.php
@@ -40 +40 @@
+                // FIX: esc_html( $_GET["msg"] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div class="notice notice-success is-dismissible"><p>' . esc_html($_GET["msg"]) . '</p> </div>';
```

### ⚫ XSS — `clasess/views/Products.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/clasess/views/Products.php
+++ b/clasess/views/Products.php
@@ -43 +43 @@
+                // FIX: esc_html( $_GET["error"] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div class="notice notice-error is-dismissible"><p>' . esc_html($_GET["error"]) . '</p> </div>';
```

---

```
======================================
Round Summary

Target:          wc-dropi-integration
Version:         4.7.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      printf(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
