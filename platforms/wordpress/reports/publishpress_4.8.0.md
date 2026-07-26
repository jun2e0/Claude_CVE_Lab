# Vulnerability Scan Report — `publishpress` v4.8.0

- Generated: 2026-07-26 15:02:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ccd98ca31ccf9ffe3c1a91156d7c7cae73842fdc7b8801c8b34aa2bcfa37bb7e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 XSS — `modules/content-board/library/content-board-utilities.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/content-board/library/content-board-utilities.php
+++ b/modules/content-board/library/content-board-utilities.php
@@ -166 +166 @@
+                        // FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo (isset($_GET['orderby']) && ! empty($_GET['orderby'])) ?
```

### 🟠 XSS — `modules/content-overview/library/content-overview-methods.php:391` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/content-overview/library/content-overview-methods.php
+++ b/modules/content-overview/library/content-overview-methods.php
@@ -391 +391 @@
+                        // FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo (isset($_GET['orderby']) && ! empty($_GET['orderby'])) ?
```

### 🟢 RCE — `modules/settings/settings.php:543` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/modules/settings/settings.php
+++ b/modules/settings/settings.php
@@ -543 +543 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $configure_callback ) + allowlist
 call_user_func($configure_callback);
```

### 🔵 RCE — `common/php/screen-options.php:223` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/common/php/screen-options.php
+++ b/common/php/screen-options.php
@@ -223 +223 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $panel['save_callback'] ) + allowlist
                 call_user_func($panel['save_callback'], $_POST);
```

## Cross-verified false positives

### ⚫ XSS — `lib/Notifications/Table/Base.php:348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Notifications/Table/Base.php
+++ b/lib/Notifications/Table/Base.php
@@ -348 +348 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr(sanitize_text_field($_REQUEST['orderby'])) . '" />';
```

### ⚫ XSS — `lib/Notifications/Table/Base.php:351` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Notifications/Table/Base.php
+++ b/lib/Notifications/Table/Base.php
@@ -351 +351 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr(sanitize_key($_REQUEST['order'])) . '" />';
```

### ⚫ XSS — `lib/Notifications/Table/Base.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Notifications/Table/Base.php
+++ b/lib/Notifications/Table/Base.php
@@ -354 +354 @@
+            // FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="post_mime_type" value="' . esc_attr(sanitize_text_field($_REQUEST['post_mime_type'])) . '" />';
```

### ⚫ XSS — `lib/Notifications/Table/Base.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Notifications/Table/Base.php
+++ b/lib/Notifications/Table/Base.php
@@ -357 +357 @@
+            // FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="detached" value="' . esc_attr(sanitize_text_field($_REQUEST['detached'])) . '" />';
```

### ⚫ XSS — `modules/content-board/library/content-board-utilities.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/content-board/library/content-board-utilities.php
+++ b/modules/content-board/library/content-board-utilities.php
@@ -169 +169 @@
+                        // FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo (isset($_GET['order']) && ! empty($_GET['order'])) ? esc_attr(sanitize_key($_GET['order'])) : 'DESC'; ?>"/>
```

### ⚫ XSS — `modules/content-overview/library/content-overview-methods.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/content-overview/library/content-overview-methods.php
+++ b/modules/content-overview/library/content-overview-methods.php
@@ -394 +394 @@
+                        // FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo (isset($_GET['order']) && ! empty($_GET['order'])) ? esc_attr(sanitize_key($_GET['order'])) : 'ASC'; ?>"/>
```

### ⚫ XSS — `modules/editorial-metadata/library/editorial-metadata-utilities.php:447` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/editorial-metadata/library/editorial-metadata-utilities.php
+++ b/modules/editorial-metadata/library/editorial-metadata-utilities.php
@@ -447 +447 @@
+                                            // FIX: esc_html( $_POST['metadata_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                             echo esc_attr(stripslashes(sanitize_textarea_field($_POST['metadata_name'])));
```

### ⚫ XSS — `modules/editorial-metadata/library/editorial-metadata-utilities.php:461` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/editorial-metadata/library/editorial-metadata-utilities.php
+++ b/modules/editorial-metadata/library/editorial-metadata-utilities.php
@@ -461 +461 @@
+                                            // FIX: esc_html( $_POST['metadata_slug'] )   /* or esc_attr / wp_kses_post depending on context */
                                             echo esc_attr(sanitize_key($_POST['metadata_slug']));
```

### ⚫ XSS — `modules/editorial-metadata/library/editorial-metadata-utilities.php:478` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/editorial-metadata/library/editorial-metadata-utilities.php
+++ b/modules/editorial-metadata/library/editorial-metadata-utilities.php
@@ -478 +478 @@
+                                                // FIX: esc_html( $_POST['metadata_description'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo esc_html(stripslashes(sanitize_textarea_field($_POST['metadata_description'])));
```

### ⚫ XSS — `modules/settings/settings.php:338` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/settings/settings.php
+++ b/modules/settings/settings.php
@@ -338 +338 @@
+					// FIX: esc_html( $_REQUEST['form-errors'] )   /* or esc_attr / wp_kses_post depending on context */
 					<p><?php echo esc_html($_REQUEST['form-errors'][$field]); ?></p>
```

---

```
======================================
Round Summary

Target:          publishpress
Version:         4.8.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 10
Root Cause:      echo (isset($_GET['orderby']) && ! empty($_GET['orderby'])) ?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
