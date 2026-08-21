# Vulnerability Scan Report — `affieasy` v1.2.2

- Generated: 2026-08-21 05:45:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38c382bb5e0d9d74aef5ad3a10f8ad0be5fd95d3154e2315dfa768b8b83bb53a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 15 |

## Findings (candidates / confirmed)

### 🟡 XSS — `views/admin/edit-table.php:447` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -447 +447 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 <p><strong><?php printf(esc_html__('Table %1$s saved', 'affieasy'), $tableName); ?></strong></p>
```

### 🟡 XSS — `views/admin/edit-table.php:453` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -453 +453 @@
+// FIX: esc_html( $tableId )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="id" name="id" value="<?php echo $tableId; ?>">
```

### 🟡 XSS — `views/admin/edit-table.php:457` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -457 +457 @@
+// FIX: esc_html( $isFromSaveActionOrNotNew )   /* or esc_attr / wp_kses_post depending on context */
 value="<?php echo $isFromSaveActionOrNotNew ? count($table->getContent()) - 1 : 0; ?>">
```

### 🟡 XSS — `views/admin/edit-table.php:471` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -471 +471 @@
+// FIX: esc_html( $tableName )   /* or esc_attr / wp_kses_post depending on context */
 <?php printf(esc_html__('Tag', 'affieasy'), $tableName); ?>
```

### 🟡 XSS — `views/admin/edit-table.php:683` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -683 +683 @@
+// FIX: esc_html( $isTableWithColumnHeader )   /* or esc_attr / wp_kses_post depending on context */
 value="<?php echo $isTableWithColumnHeader ? $firstRow[$i]->value : ''; ?>">
```

### 🟡 XSS — `views/admin/edit-table.php:739` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -739 +739 @@
+// FIX: esc_html( $cellType )   /* or esc_attr / wp_kses_post depending on context */
 data-cell-type="<?php echo $cellType; ?>">
```

### 🟡 XSS — `views/admin/edit-table.php:749` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -749 +749 @@
+// FIX: esc_html( $cellType )   /* or esc_attr / wp_kses_post depending on context */
 data-cell-type="<?php echo $cellType; ?>">
```

### 🟡 XSS — `views/admin/edit-table.php:755` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -755 +755 @@
+// FIX: esc_html( $cellValue )   /* or esc_attr / wp_kses_post depending on context */
 value="<?php echo $cellValue; ?>">
```

### 🟡 XSS — `views/admin/edit-table.php:773` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -773 +773 @@
+// FIX: esc_html( $cellValue )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo empty($cellValue) ?
```

### 🟡 XSS — `views/admin/edit-table.php:785` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -785 +785 @@
+// FIX: esc_html( $cellType )   /* or esc_attr / wp_kses_post depending on context */
 data-cell-type="<?php echo $cellType; ?>">
```

### 🟡 XSS — `views/admin/edit-table.php:791` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -791 +791 @@
+// FIX: esc_html( $cellValue )   /* or esc_attr / wp_kses_post depending on context */
 value="<?php echo $cellValue; ?>">
```

### 🟡 XSS — `views/admin/edit-table.php:802` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -802 +802 @@
+// FIX: esc_html( $affiliateLink )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo AFES_GenerationUtils::get_affiliate_link_style($affiliateLink); ?>
```

### 🟡 XSS — `views/admin/edit-table.php:807` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-table.php
+++ b/views/admin/edit-table.php
@@ -807 +807 @@
+// FIX: esc_html( $affiliateLink )   /* or esc_attr / wp_kses_post depending on context */
 <span><?php echo $affiliateLink->linkText; ?></span>
```

### 🟡 XSS — `views/admin/edit-webshop.php:118` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-webshop.php
+++ b/views/admin/edit-webshop.php
@@ -118 +118 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 <p><strong><?php printf(esc_html__('Webshop %1$s saved', 'affieasy'), $webshopName); ?></strong></p>
```

### 🟡 XSS — `views/admin/edit-webshop.php:166` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/edit-webshop.php
+++ b/views/admin/edit-webshop.php
@@ -166 +166 @@
+// FIX: esc_html( $webshopId )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="id" name="id" value="<?php echo $webshopId; ?>">
```

---

```
======================================
Round Summary

Target:          affieasy
Version:         1.2.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      15  FalsePositives(x-verified): 0
Root Cause:      <p><strong><?php printf(esc_html__('Table %1$s saved', 'affieasy'), $tableName);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
