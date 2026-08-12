# Vulnerability Scan Report — `secure-copy-content-protection` v5.2.3

- Generated: 2026-08-12 04:47:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2eeaf371554cc4960521bf5986829050b99d9d19f302c62fbb7d681cfa4c5850`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/class-secure-copy-content-protection-admin.php:667` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-secure-copy-content-protection-admin.php
+++ b/admin/class-secure-copy-content-protection-admin.php
@@ -667 +667 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile($file_path);
```

### 🟡 SQLI — `admin/class-secure-copy-content-protection-admin.php:735` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-secure-copy-content-protection-admin.php
+++ b/admin/class-secure-copy-content-protection-admin.php
@@ -735 +735 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $formfields )   /* never interpolate raw */
 $formfields = $wpdb->get_results($sql, 'ARRAY_A');
```

### 🟡 SQLI — `admin/class-secure-copy-content-protection-admin.php:812` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-secure-copy-content-protection-admin.php
+++ b/admin/class-secure-copy-content-protection-admin.php
@@ -812 +812 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_var($sql);
```

### ⚪ SQLI — `includes/lists/class-secure-copy-content-protection-results-list-table.php:103` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-secure-copy-content-protection-results-list-table.php
+++ b/includes/lists/class-secure-copy-content-protection-results-list-table.php
@@ -103 +103 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 		$result = $wpdb->get_results(
```

### ⚪ SQLI — `includes/lists/class-secure-copy-content-protection-results-list-table.php:115` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-secure-copy-content-protection-results-list-table.php
+++ b/includes/lists/class-secure-copy-content-protection-results-list-table.php
@@ -115 +115 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 		$result = $wpdb->get_results($sql, 'ARRAY_A');
```

### ⚪ SQLI — `includes/lists/class-secure-copy-content-protection-results-list-table.php:124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-secure-copy-content-protection-results-list-table.php
+++ b/includes/lists/class-secure-copy-content-protection-results-list-table.php
@@ -124 +124 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 		$result = $wpdb->get_results($sql, 'ARRAY_A');
```

### ⚪ SQLI — `includes/lists/class-secure-copy-content-protection-results-list-table.php:139` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-secure-copy-content-protection-results-list-table.php
+++ b/includes/lists/class-secure-copy-content-protection-results-list-table.php
@@ -139 +139 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 		$result = $wpdb->get_results($sql, 'ARRAY_A');
```

### ⚪ SQLI — `includes/lists/class-secure-copy-content-protection-results-list-table.php:190` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-secure-copy-content-protection-results-list-table.php
+++ b/includes/lists/class-secure-copy-content-protection-results-list-table.php
@@ -190 +190 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 		$result = $wpdb->get_row(
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/results/secure-copy-content-protection-results-display.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/results/secure-copy-content-protection-results-display.php
+++ b/admin/partials/results/secure-copy-content-protection-results-display.php
@@ -49 +49 @@
+                                            // FIX: esc_html( $copy_content['subscribe_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="<?php echo esc_attr($copy_content['subscribe_id']); ?>" <?php echo(isset($_REQUEST['orderbyshortcode']) && $_REQUEST['orderbyshortcode'] == $copy_content['subscribe_id']) ? 'selected' : ''; ?>><?php echo esc_html( $copy_content['subscribe_id']); ?></option>
```

### ⚫ XSS — `admin/partials/results/secure-copy-content-protection-results-display.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/results/secure-copy-content-protection-results-display.php
+++ b/admin/partials/results/secure-copy-content-protection-results-display.php
@@ -66 +66 @@
+                                            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="<?php echo esc_attr($key); ?>" <?php echo $user_role_key == $key ? 'selected' : ''; ?>><?php echo esc_html($roles); ?></option>
```

---

```
======================================
Round Summary

Target:          secure-copy-content-protection
Version:         5.2.3
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      readfile($file_path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
