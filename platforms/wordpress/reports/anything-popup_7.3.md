# Vulnerability Scan Report — `anything-popup` v7.3

- Generated: 2026-12-09 10:43:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `163d39e7f57a331d52cd172065fe934597f2af5a67eae05ab9e7e6bcfdd1c57d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `pages/content-management-edit.php:182` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -182 +182 @@
+// FIX: esc_html( $form['pop_width'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="pop_width" type="text" id="pop_width" value="<?php echo $form['pop_width']; ?>" size="20" maxlength="3" />
```

### 🟡 XSS — `pages/content-management-edit.php:186` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -186 +186 @@
+// FIX: esc_html( $form['pop_height'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="pop_height" type="text" id="pop_height" value="<?php echo $form['pop_height']; ?>" size="20" maxlength="3" />
```

### 🟡 XSS — `pages/content-management-edit.php:190` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -190 +190 @@
+// FIX: esc_html( $form['pop_headercolor'] )   /* or esc_attr / wp_kses_post depending on context */
 <input class="color" type="text" name="pop_headercolor" id="pop_headercolor" value="<?php echo $form['pop_headercolor']; ?>" maxlength="7" />
```

### 🟡 XSS — `pages/content-management-edit.php:194` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -194 +194 @@
+// FIX: esc_html( $form['pop_bordercolor'] )   /* or esc_attr / wp_kses_post depending on context */
 <input class="color" type="text" name="pop_bordercolor" id="pop_bordercolor" value="<?php echo $form['pop_bordercolor']; ?>" maxlength="7" />
```

### 🟡 XSS — `pages/content-management-edit.php:198` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -198 +198 @@
+// FIX: esc_html( $form['pop_header_fontcolor'] )   /* or esc_attr / wp_kses_post depending on context */
 <input class="color" type="text" name="pop_header_fontcolor" id="pop_header_fontcolor" value="<?php echo $form['pop_header_fontcolor']; ?>" maxlength="7" />
```

### 🔵 XSS — `pages/content-management-add.php:2` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-add.php
+++ b/pages/content-management-add.php
@@ -2 +2 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ( ! empty( $_POST ) && ! wp_verify_nonce( $_REQUEST['wp_create_nonce'], 'content-management-add-nonce' ) )  { die('<p>Security check failed.</p>'); } ?>
```

### 🔵 XSS — `pages/content-management-edit.php:2` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -2 +2 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ( ! empty( $_POST ) && ! wp_verify_nonce( $_REQUEST['wp_create_nonce'], 'content-management-edit-nonce' ) )  { die('<p>Security check failed.</p>'); } ?>
```

### 🔵 XSS — `pages/content-management-show.php:2` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-show.php
+++ b/pages/content-management-show.php
@@ -2 +2 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ( ! empty( $_POST ) && ! wp_verify_nonce( $_REQUEST['wp_create_nonce'], 'content-management-show-nonce' ) )  { die('<p>Security check failed.</p>'); } ?>
```

### ⚪ XSS — `anything-popup.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/anything-popup.php
+++ b/anything-popup.php
@@ -16 +16 @@
+// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 if(preg_match('#' . basename(__FILE__) . '#', $_SERVER['PHP_SELF'])) { die('You are not allowed to call this page directly.'); }
```

### ⚪ XSS — `pages/content-management-add.php:1` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-add.php
+++ b/pages/content-management-add.php
@@ -1 +1 @@
+// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(preg_match('#' . basename(__FILE__) . '#', $_SERVER['PHP_SELF'])) { die('You are not allowed to call this page directly.'); } ?>
```

### ⚪ XSS — `pages/content-management-edit.php:1` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -1 +1 @@
+// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(preg_match('#' . basename(__FILE__) . '#', $_SERVER['PHP_SELF'])) { die('You are not allowed to call this page directly.'); } ?>
```

### ⚪ XSS — `pages/content-management-show.php:1` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-show.php
+++ b/pages/content-management-show.php
@@ -1 +1 @@
+// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(preg_match('#' . basename(__FILE__) . '#', $_SERVER['PHP_SELF'])) { die('You are not allowed to call this page directly.'); } ?>
```

---

```
======================================
Round Summary

Target:          anything-popup
Version:         7.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      <input name="pop_width" type="text" id="pop_width" value="<?php echo $form['pop_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
