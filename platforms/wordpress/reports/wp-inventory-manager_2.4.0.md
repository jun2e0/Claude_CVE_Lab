# Vulnerability Scan Report — `wp-inventory-manager` v2.4.0

- Generated: 2026-07-17 11:44:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `341a328fde9372eafb4665325022c11a1e189b11a8ea6511b09e530e6afda673`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

## Cross-verified false positives

### ⚫ XSS — `views/loop-all-sample.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/loop-all-sample.php
+++ b/views/loop-all-sample.php
@@ -46 +46 @@
+	// FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses( urldecode( $_GET['message'] ), 'post' );
```

### ⚫ XSS — `views/loop-all-table.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/loop-all-table.php
+++ b/views/loop-all-table.php
@@ -35 +35 @@
+	// FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post(urldecode( $_GET['message'] ));
```

### ⚫ XSS — `views/loop-all.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/loop-all.php
+++ b/views/loop-all.php
@@ -40 +40 @@
+	// FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post(urldecode( $_GET['message'] ));
```

### ⚫ XSS — `views/loop-category-table.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/loop-category-table.php
+++ b/views/loop-category-table.php
@@ -34 +34 @@
+    // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
     echo wp_kses_post(urldecode( $_GET['message'] ));
```

### ⚫ XSS — `views/loop-category.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/loop-category.php
+++ b/views/loop-category.php
@@ -35 +35 @@
+    // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
     echo wp_kses_post(urldecode( $_GET['message'] ));
```

---

```
======================================
Round Summary

Target:          wp-inventory-manager
Version:         2.4.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
