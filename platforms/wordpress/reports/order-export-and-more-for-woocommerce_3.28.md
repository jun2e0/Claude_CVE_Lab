# Vulnerability Scan Report — `order-export-and-more-for-woocommerce` v3.28

- Generated: 2026-08-04 12:58:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `272fb85c9ea98f2ed6507d37649af8bc5310140fb790f83cdac225eb6fc49b3e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `inc/jem-exporter.php:562` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/jem-exporter.php
+++ b/inc/jem-exporter.php
@@ -562 +562 @@
+// FIX: json_decode($val) OR unserialize($val, ['allowed_classes' => false])
 if (count(maybe_unserialize($val)) == 1) {
```

### 🟡 DESERIALIZE — `inc/jem-exporter.php:566` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/jem-exporter.php
+++ b/inc/jem-exporter.php
@@ -566 +566 @@
+// FIX: json_decode($val) OR unserialize($val, ['allowed_classes' => false])
 $val = maybe_unserialize($val);
```

### 🟡 DESERIALIZE — `inc/jem-exporter.php:575` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/jem-exporter.php
+++ b/inc/jem-exporter.php
@@ -575 +575 @@
+// FIX: json_decode($child_val) OR unserialize($child_val, ['allowed_classes' => false])
 if (is_array(maybe_unserialize($child_val)) && count(maybe_unserialize($child_val)) == 1) {
```

### 🟡 DESERIALIZE — `inc/jem-exporter.php:579` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/jem-exporter.php
+++ b/inc/jem-exporter.php
@@ -579 +579 @@
+// FIX: json_decode($child_val) OR unserialize($child_val, ['allowed_classes' => false])
 maybe_unserialize($child_val);
```

## Cross-verified false positives

### ⚫ XSS — `inc/templates/meta.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/templates/meta.php
+++ b/inc/templates/meta.php
@@ -20 +20 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="_wp_http_referer" value="<?php echo urlencode(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'] ?? '' ))); ?>">
```

### ⚫ XSS — `inc/templates/tab-settings.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/templates/tab-settings.php
+++ b/inc/templates/tab-settings.php
@@ -27 +27 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="_wp_http_referer" value="<?php echo urlencode(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'] ?? '' ))); ?>">
```

---

```
======================================
Round Summary

Target:          order-export-and-more-for-woocommerce
Version:         3.28
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      if (count(maybe_unserialize($val)) == 1) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
