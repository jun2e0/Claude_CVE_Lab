# Vulnerability Scan Report — `insert-html-snippet` v1.4.6

- Generated: 2026-07-23 12:14:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1983de812483472f06fd28edca82bd0409aab99704f7fd620bb6851a9b9751bb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 6 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🔵 XSS — `admin/settings.php:92` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -92 +92 @@
+								// FIX: esc_html( $_POST['xyz_ihs_sort_by_field'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="id" <?php if(isset($_POST['xyz_ihs_sort_by_field']) && $_POST['xyz_ihs_sort_by_field']=='id'){echo 'selected';} else if(get_option('xyz_ihs_sort_field_name')=="id"){echo 'selected';} ?>>Based on create time</option>
```

### 🔵 XSS — `admin/settings.php:93` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -93 +93 @@
+								// FIX: esc_html( $_POST['xyz_ihs_sort_by_field'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="title" <?php if(isset($_POST['xyz_ihs_sort_by_field']) && $_POST['xyz_ihs_sort_by_field']=='title'){ echo 'selected';}elseif(get_option('xyz_ihs_sort_field_name')=="title"){echo 'selected';} ?>>Based on name</option>
```

### 🔵 XSS — `admin/settings.php:97` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -97 +97 @@
+								// FIX: esc_html( $_POST['xyz_ihs_sort_by_order'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="asc" <?php if(isset($_POST['xyz_ihs_sort_by_order']) && $_POST['xyz_ihs_sort_by_order']=='asc'){ echo 'selected';}elseif(get_option('xyz_ihs_sort_order')=="asc"){echo 'selected';} ?>>Ascending</option>
```

### 🔵 XSS — `admin/settings.php:98` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -98 +98 @@
+								// FIX: esc_html( $_POST['xyz_ihs_sort_by_order'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="desc" <?php if(isset($_POST['xyz_ihs_sort_by_order']) && $_POST['xyz_ihs_sort_by_order']=='desc'){echo 'selected';} elseif(get_option('xyz_ihs_sort_order')=="desc"){echo 'selected';} ?>>Descending</option>
```

### 🔵 XSS — `admin/snippet-add.php:110` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-add.php
+++ b/admin/snippet-add.php
@@ -110 +110 @@
+								// FIX: esc_html( $_POST['xyz_ihs_insertionMethod'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="<?php echo XYZ_IHS_INSERTION_METHOD['AUTOMATIC']; ?>" <?php if (isset($_POST['xyz_ihs_insertionMethod']) && $_POST['xyz_ihs_insertionMethod'] == XYZ_IHS_INSERTION_METHOD['AUTOMATIC']) {
```

### 🔵 XSS — `admin/snippet-add.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-add.php
+++ b/admin/snippet-add.php
@@ -113 +113 @@
+								// FIX: esc_html( $_POST['xyz_ihs_insertionMethod'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="<?php echo XYZ_IHS_INSERTION_METHOD['SHORT_CODE']; ?>" <?php if (isset($_POST['xyz_ihs_insertionMethod']) && $_POST['xyz_ihs_insertionMethod'] == XYZ_IHS_INSERTION_METHOD['SHORT_CODE']) {
```

## Cross-verified false positives

### ⚫ XSS — `admin/settings.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -122 +122 @@
+// FIX: esc_html( $_POST['xyz_ihs_limit'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(isset($_POST['xyz_ihs_limit']) ){echo abs(intval($_POST['xyz_ihs_limit']));}else{print(get_option('xyz_ihs_limit'));} ?>" />
```

### ⚫ XSS — `admin/settings.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -122 +122 @@
+// FIX: esc_html( $_POST['xyz_ihs_limit'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(isset($_POST['xyz_ihs_limit']) ){echo abs(intval($_POST['xyz_ihs_limit']));}else{print(get_option('xyz_ihs_limit'));} ?>" />
```

### ⚫ SQLI — `admin/snippet-add.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-add.php
+++ b/admin/snippet-add.php
@@ -37 +37 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $snippet_count )   /* never interpolate raw */
 			$snippet_count = $wpdb->query($wpdb->prepare( 'SELECT * FROM '.$wpdb->prefix.'xyz_ihs_short_code WHERE title=%s' ,$xyz_ihs_title)) ;
```

### ⚫ XSS — `admin/snippet-add.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-add.php
+++ b/admin/snippet-add.php
@@ -182 +182 @@
+// FIX: esc_html( $_POST['snippetTitle'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(isset($_POST['snippetTitle'])){ echo esc_attr($_POST['snippetTitle']);}?>">
```

### ⚫ XSS — `admin/snippet-add.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-add.php
+++ b/admin/snippet-add.php
@@ -194 +194 @@
+                                // FIX: esc_html( $_POST['xyz_ihs_snippetDescription'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo esc_attr(sanitize_text_field($_POST['xyz_ihs_snippetDescription']));
```

### ⚫ XSS — `admin/snippet-add.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-add.php
+++ b/admin/snippet-add.php
@@ -210 +210 @@
+							// FIX: esc_html( $_POST['snippetContent'] )   /* or esc_attr / wp_kses_post depending on context */
 							<textarea name="snippetContent" style="width:80%;height:150px;"><?php if(isset($_POST['snippetContent'])){ echo esc_textarea($_POST['snippetContent']);}?></textarea>
```

### ⚫ SQLI — `admin/snippet-edit.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-edit.php
+++ b/admin/snippet-edit.php
@@ -67 +67 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $snippet_count )   /* never interpolate raw */
 		$snippet_count = $wpdb->query($wpdb->prepare( 'SELECT * FROM '.$wpdb->prefix.'xyz_ihs_short_code WHERE id!=%d AND title=%s LIMIT 0,1',$xyz_ihs_snippetId,$xyz_ihs_title)) ;
```

### ⚫ XSS — `admin/snippet-edit.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-edit.php
+++ b/admin/snippet-edit.php
@@ -128 +128 @@
+				// FIX: esc_html( $_POST['snippetId'] )   /* or esc_attr / wp_kses_post depending on context */
 				value="<?php if(isset($_POST['snippetId'])){ echo esc_attr($_POST['snippetId']);}else{ echo esc_attr($snippetDetails->id); }?>">
```

### ⚫ XSS — `admin/snippet-edit.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-edit.php
+++ b/admin/snippet-edit.php
@@ -141 +141 @@
+							// FIX: esc_html( $_POST['snippetTitle'] )   /* or esc_attr / wp_kses_post depending on context */
 							value="<?php if(isset($_POST['snippetTitle'])){ echo esc_attr($_POST['snippetTitle']);}else{ echo esc_attr($snippetDetails->title); }?>"></td>
```

### ⚫ XSS — `admin/snippet-edit.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-edit.php
+++ b/admin/snippet-edit.php
@@ -148 +148 @@
+                           // FIX: esc_html( $_POST['xyz_ihs_snippetDescription'] )   /* or esc_attr / wp_kses_post depending on context */
                            if(isset($_POST['xyz_ihs_snippetDescription'])){ echo esc_attr($_POST['xyz_ihs_snippetDescription']);}else{ echo esc_attr($snippetDetails->description); } ?></textarea>
```

### ⚫ XSS — `admin/snippet-edit.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/snippet-edit.php
+++ b/admin/snippet-edit.php
@@ -230 +230 @@
+							// FIX: esc_html( $_POST['snippetContent'] )   /* or esc_attr / wp_kses_post depending on context */
 							<textarea name="snippetContent" style="width:80%;height:150px;"><?php if(isset($_POST['snippetContent'])){ echo esc_textarea($_POST['snippetContent']);}else{ echo esc_textarea($snippetDetails->content); }?></textarea>
```

---

```
======================================
Round Summary

Target:          insert-html-snippet
Version:         1.4.6
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 11
Root Cause:      <option value="id" <?php if(isset($_POST['xyz_ihs_sort_by_field']) && $_POST['xy
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
