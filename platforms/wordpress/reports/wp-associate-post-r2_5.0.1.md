# Vulnerability Scan Report — `wp-associate-post-r2` v5.0.1

- Generated: 2026-09-02 06:10:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `491be588416d61cd17dccf0c788418e2c39cfe282000252d52273c3e09c59245`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/class-main.php:569` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-main.php
+++ b/classes/class-main.php
@@ -569 +569 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 XSS — `classes/class-main.php:580` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-main.php
+++ b/classes/class-main.php
@@ -580 +580 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 XSS — `classes/class-main.php:618` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-main.php
+++ b/classes/class-main.php
@@ -618 +618 @@
+// FIX: esc_html( $item_table_html )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $item_table_html; ?>
```

### 🟡 XSS — `classes/class-main.php:638` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-main.php
+++ b/classes/class-main.php
@@ -638 +638 @@
+// FIX: esc_html( $preview_html )   /* or esc_attr / wp_kses_post depending on context */
 <div class="display-preview"><?php echo $preview_html; ?></div>
```

### 🔵 LFI — `classes/class-main.php:329` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches readfile, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-main.php
+++ b/classes/class-main.php
@@ -329 +329 @@
+				// FIX: use an allowlist; validate_file($_FILES['option_import_file']) and restrict to a known base dir
 				readfile( $_FILES['option_import_file']['tmp_name'] );
```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class-main.php:368` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_cache_clear is [ANY-LOGGED-IN? | HIGH] with guard=wpap_cache_clear and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/class-main.php:548` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-main.php
+++ b/classes/class-main.php
@@ -548 +548 @@
+					// FIX: esc_html( $input_keyword )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="q_kw" value="<?php echo esc_attr( $input_keyword ); ?>" id="wpap-search-keyword" placeholder="<?php echo esc_attr_e( 'Keyword', 'wp-associate-post-r2' ); ?>">
```

### ⚫ XSS — `classes/class-main.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-main.php
+++ b/classes/class-main.php
@@ -549 +549 @@
+					// FIX: esc_html( $_GET['type'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="type" value="<?php echo esc_attr( $_GET['type'] ); ?>">
```

### ⚫ XSS — `classes/class-main.php:550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-main.php
+++ b/classes/class-main.php
@@ -550 +550 @@
+					// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="tab" value="<?php echo esc_attr( $_GET['tab'] ); ?>">
```

### ⚫ XSS — `classes/class-main.php:551` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-main.php
+++ b/classes/class-main.php
@@ -551 +551 @@
+					// FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="post_id" value="<?php echo esc_attr( $_GET['post_id'] ); ?>">
```

---

```
======================================
Round Summary

Target:          wp-associate-post-r2
Version:         5.0.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 4
Root Cause:      printf(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
