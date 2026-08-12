# Vulnerability Scan Report — `saphali-woocommerce-lite` v2.0.1

- Generated: 2026-08-12 00:34:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f436f0288fb64af817b701835e059f5eb22256d91005ca41d4ea1c0c475feea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 5 |
| ⚪ needs_review | 5 |

## Findings (candidates / confirmed)

### 🔵 XSS — `admin/admin-page-block.php:175` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin-page-block.php
+++ b/admin/admin-page-block.php
@@ -175 +175 @@
+            // FIX: esc_html( $_GET["tab"] )   /* or esc_attr / wp_kses_post depending on context */
             <li><a href="admin.php?page=woocommerce_saphali_s_l" <?php if(empty($_GET["tab"])) echo 'class="current"';?> ><?php _e('Управление полями', 'saphali-woocommerce-lite'); ?></a> | </li>
```

### 🔵 XSS — `admin/admin-page-block.php:176` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin-page-block.php
+++ b/admin/admin-page-block.php
@@ -176 +176 @@
+            // FIX: esc_html( $_GET["tab"] )   /* or esc_attr / wp_kses_post depending on context */
             <!-- <li><a href="admin.php?page=woocommerce_saphali_s_l&tab=2" <?php if(!empty($_GET["tab"]) && $_GET["tab"] == 2) echo 'class="current"';?>><?php _e('Число колонок в каталоге', 'saphali-woocommerce-lite'); ?></a> | </li> -->
```

### 🔵 XSS — `admin/admin-page-block.php:177` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin-page-block.php
+++ b/admin/admin-page-block.php
@@ -177 +177 @@
+            // FIX: esc_html( $_GET["tab"] )   /* or esc_attr / wp_kses_post depending on context */
             <li><a href="admin.php?page=woocommerce_saphali_s_l&tab=1" <?php if(!empty($_GET["tab"]) && $_GET["tab"] == 1) echo 'class="current"';?>><span color="red"><?php _e('Дополнительная информация', 'saphali-woocommerce-lite'); ?></span></a></li>
```

### 🔵 LFI — `admin/admin-page-block.php:392` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin-page-block.php
+++ b/admin/admin-page-block.php
@@ -392 +392 @@
+    // FIX: use an allowlist; validate_file($_GET["tab"]) and restrict to a known base dir
     <?php include_once (SAPHALI_PLUGIN_DIR_PATH . 'go_pro.php');  } elseif($_GET["tab"] == 2) { ?>
```

### 🔵 LFI — `admin/admin-page.php:595` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin-page.php
+++ b/admin/admin-page.php
@@ -595 +595 @@
+    // FIX: use an allowlist; validate_file($_GET["tab"]) and restrict to a known base dir
     <?php include_once (SAPHALI_PLUGIN_DIR_PATH . 'go_pro.php');  } elseif($_GET["tab"] == 2) { ?>
```

### ⚪ XSS — `admin/admin-page.php:89` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin-page.php
+++ b/admin/admin-page.php
@@ -89 +89 @@
+            // FIX: esc_html( $_GET["tab"] )   /* or esc_attr / wp_kses_post depending on context */
             <li><a href="admin.php?page=woocommerce_saphali_s_l" <?php if(empty($_GET["tab"])) echo 'class="current"';?> ><?php _e('Управление полями', 'saphali-woocommerce-lite'); ?></a> | </li>
```

### ⚪ XSS — `admin/admin-page.php:90` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin-page.php
+++ b/admin/admin-page.php
@@ -90 +90 @@
+            // FIX: esc_html( $_GET["tab"] )   /* or esc_attr / wp_kses_post depending on context */
             <li><a href="admin.php?page=woocommerce_saphali_s_l&tab=2" <?php if(!empty($_GET["tab"]) && $_GET["tab"] == 2) echo 'class="current"';?>><?php _e('Число колонок в каталоге', 'saphali-woocommerce-lite'); ?></a> | </li>
```

### ⚪ XSS — `admin/admin-page.php:91` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin-page.php
+++ b/admin/admin-page.php
@@ -91 +91 @@
+            // FIX: esc_html( $_GET["tab"] )   /* or esc_attr / wp_kses_post depending on context */
             <li><a href="admin.php?page=woocommerce_saphali_s_l&tab=1" <?php if(!empty($_GET["tab"]) && $_GET["tab"] == 1) echo 'class="current"';?>><span color="red"><?php _e('Дополнительная информация', 'saphali-woocommerce-lite'); ?></span></a></li>
```

### ⚪ OPTIONS_WRITE — `count-column.php:8` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/count-column.php
+++ b/count-column.php
@@ -8 +8 @@
-				if(!update_option('column_count_saphali',$_POST['column_count_saphali'])) add_option('column_count_saphali',$_POST['column_count_saphali']); 
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+				if(!update_option('column_count_saphali',$_POST['column_count_saphali'])) add_option('column_count_saphali',$_POST['column_count_saphali']);
```

### ⚪ OPTIONS_WRITE — `count-column.php:8` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/count-column.php
+++ b/count-column.php
@@ -8 +8 @@
-				if(!update_option('column_count_saphali',$_POST['column_count_saphali'])) add_option('column_count_saphali',$_POST['column_count_saphali']); 
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+				if(!update_option('column_count_saphali',$_POST['column_count_saphali'])) add_option('column_count_saphali',$_POST['column_count_saphali']);
```

---

```
======================================
Round Summary

Target:          saphali-woocommerce-lite
Version:         2.0.1
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      <li><a href="admin.php?page=woocommerce_saphali_s_l" <?php if(empty($_GET["tab"]
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
