# Vulnerability Scan Report — `ajax-search-for-woocommerce` v1.33.0

- Generated: 2026-07-17 08:25:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5b4c9c74dd2bca05a00553bfb0a5fd0fffac0114498a6491b6e9e91883339d5d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `partials/admin/debug/body-term.php:69` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/partials/admin/debug/body-term.php
+++ b/partials/admin/debug/body-term.php
@@ -69 +69 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 <td><b><?php echo $key; ?>: </b></td>
```

### 🟡 XSS — `partials/admin/debug/body-term.php:89` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/partials/admin/debug/body-term.php
+++ b/partials/admin/debug/body-term.php
@@ -89 +89 @@
+// FIX: esc_html( $wordlist )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo count( $wordlist ); ?></td>
```

### 🟡 XSS — `partials/admin/debug/body-term.php:97` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/partials/admin/debug/body-term.php
+++ b/partials/admin/debug/body-term.php
@@ -97 +97 @@
+// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $term . '<br />'; ?>
```

## Cross-verified false positives

### ⚫ XSS — `includes/Helpers.php:2205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Helpers.php
+++ b/includes/Helpers.php
@@ -2205 +2205 @@
+            // FIX: esc_html( $_GET['fibodebug'] )   /* or esc_attr / wp_kses_post depending on context */
             printf( '<input type="hidden" name="fibodebug" value="%s"/>', esc_attr( $_GET['fibodebug'] ) );
```

### ⚫ XSS — `partials/admin/debug/body-term.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/admin/debug/body-term.php
+++ b/partials/admin/debug/body-term.php
@@ -29 +29 @@
+		// FIX: esc_html( $termID )   /* or esc_attr / wp_kses_post depending on context */
 		value="<?php echo esc_html( $termID ); ?>"
```

### ⚫ XSS — `partials/admin/debug/body-term.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/admin/debug/body-term.php
+++ b/partials/admin/debug/body-term.php
@@ -35 +35 @@
+			// FIX: esc_html( $taxonomy )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option value="' . esc_attr( $taxonomy->name ) . '">' . esc_html( $taxonomy->label ) . '</option>';
```

### ⚫ XSS — `partials/admin/debug/body-term.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/admin/debug/body-term.php
+++ b/partials/admin/debug/body-term.php
@@ -44 +44 @@
+		// FIX: esc_html( $lang )   /* or esc_attr / wp_kses_post depending on context */
 		value="<?php echo esc_html( $lang ); ?>"
```

---

```
======================================
Round Summary

Target:          ajax-search-for-woocommerce
Version:         1.33.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      <td><b><?php echo $key; ?>: </b></td>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
