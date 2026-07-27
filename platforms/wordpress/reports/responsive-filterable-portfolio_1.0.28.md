# Vulnerability Scan Report — `responsive-filterable-portfolio` v1.0.28

- Generated: 2026-07-27 06:39:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `62a56ffad2a8284d7a97a1df31cfb019c6120368deacdf983720439ade7d8075`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 7 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `wp-best-portfolio.php:1441` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -1441 +1441 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results($query, ARRAY_A);
```

### 🟡 SQLI — `wp-best-portfolio.php:1690` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -1690 +1690 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-best-portfolio.php:1759` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -1759 +1759 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-best-portfolio.php:1847` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -1847 +1847 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-best-portfolio.php:1914` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -1914 +1914 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-best-portfolio.php:2005` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -2005 +2005 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-best-portfolio.php:2074` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -2074 +2074 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

## Cross-verified false positives

### ⚫ XSS — `wp-best-portfolio.php:2701` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -2701 +2701 @@
+                                                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 <input type="hidden" name="videoid" id="videoid" value="<?php echo (int) $_GET['id']; ?>">
```

### ⚫ XSS — `wp-best-portfolio.php:2936` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -2936 +2936 @@
+                                                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 <input type="hidden" name="imageid" id="imageid" value="<?php echo intval($_GET['id']); ?>">
```

### ⚫ XSS — `wp-best-portfolio.php:3140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-best-portfolio.php
+++ b/wp-best-portfolio.php
@@ -3140 +3140 @@
+                                                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 <input type="hidden" name="linkid" id="linkid" value="<?php echo (int) $_GET['id']; ?>">
```

---

```
======================================
Round Summary

Target:          responsive-filterable-portfolio
Version:         1.0.28
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      $rows = $wpdb->get_results($query, ARRAY_A);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
