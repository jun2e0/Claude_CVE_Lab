# Vulnerability Scan Report — `comment-image` v1.2.3

- Generated: 2026-08-10 22:34:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4fd5b69352ce096be4dbc85fed74716bf4309ddfe1a4db0ea116d74196518c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `plugin.php:76` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/plugin.php
+++ b/plugin.php
@@ -76 +76 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             move_uploaded_file($_FILES[$field]['tmp_name'], $dest);
```

### 🔵 OPTIONS_WRITE — `options.php:8` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -8 +8 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('commentimage', $options);
```

### 🔵 XSS — `options.php:42` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -42 +42 @@
+                        // FIX: esc_html( $options['field'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="0" <?php echo $options['field'] == '0' ? 'selected' : ''; ?>>Inject via WordPress hook</option>
```

### 🔵 XSS — `options.php:43` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -43 +43 @@
+                        // FIX: esc_html( $options['field'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="1" <?php echo $options['field'] == '1' ? 'selected' : ''; ?>>Inject via Javascript</option>
```

### 🔵 XSS — `options.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -44 +44 @@
+                        // FIX: esc_html( $options['field'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="2" <?php echo $options['field'] == '2' ? 'selected' : ''; ?>>Do not inject, manually added</option>
```

### 🔶 FILE_UPLOAD — `plugin.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in commentimage_comment_post (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `options.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -62 +62 @@
+                    // FIX: esc_html( $options['label'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" size="20" name="options[label]" value="<?php echo htmlspecialchars($options['label']); ?>"/>
```

### ⚫ XSS — `options.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -70 +70 @@
+                    // FIX: esc_html( $options['width'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" size="5" name="options[width]" value="<?php echo htmlspecialchars($options['width']); ?>"/>
```

---

```
======================================
Round Summary

Target:          comment-image
Version:         1.2.3
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      move_uploaded_file($_FILES[$field]['tmp_name'], $dest);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
