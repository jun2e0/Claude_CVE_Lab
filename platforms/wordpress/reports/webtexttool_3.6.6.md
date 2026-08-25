# Vulnerability Scan Report — `webtexttool` v3.6.6

- Generated: 2026-08-25 01:32:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7c876e8ae3da88f22120ea55753651b869a0ae4c4c242349234cfa076c35a86e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 9 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/partials/tools/wtt-tools-import.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tools/wtt-tools-import.php
+++ b/admin/partials/tools/wtt-tools-import.php
@@ -101 +101 @@
+// FIX: esc_html( $element )   /* or esc_attr / wp_kses_post depending on context */
 printf('<li>%s</li>', $element);
```

### 🟢 XSS — `admin/class-webtexttool-admin.php:265` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-webtexttool-admin.php
+++ b/admin/class-webtexttool-admin.php
@@ -265 +265 @@
+// FIX: esc_html( $pageSeoScore )   /* or esc_attr / wp_kses_post depending on context */
 echo $pageSeoScore ? $this->create_score_color('SEO', $pageSeoScore) : "";
```

### 🟢 RCE — `core/class-webtexttool-core.php:385` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/class-webtexttool-core.php
+++ b/core/class-webtexttool-core.php
@@ -385 +385 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( [ $this, 'input_' . $type2 ], $key, $field );
```

### 🟢 RCE — `core/class-webtexttool-core.php:408` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/class-webtexttool-core.php
+++ b/core/class-webtexttool-core.php
@@ -408 +408 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( [ $this, 'input_' . $type ], $key, $field );  // i.e. $TYPE = text so it calls function input_text (see above)
```

### 🔵 OPTIONS_WRITE — `admin/class-webtexttool-admin.php:521` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-webtexttool-admin.php
+++ b/admin/class-webtexttool-admin.php
@@ -521 +521 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option('tm_api_key', $post_data['apiKey']);
```

### 🔵 OPTIONS_WRITE — `admin/class-webtexttool-admin.php:565` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-webtexttool-admin.php
+++ b/admin/class-webtexttool-admin.php
@@ -565 +565 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('tm_doctypes', $post_data, false);
```

### 🔵 OPTIONS_WRITE — `admin/class-webtexttool-admin.php:620` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-webtexttool-admin.php
+++ b/admin/class-webtexttool-admin.php
@@ -620 +620 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('wtt-plugin-notice-dismissed', $code);
```

### 🔵 XSS — `admin/partials/tools/wtt-tools-import.php:91` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tools/wtt-tools-import.php
+++ b/admin/partials/tools/wtt-tools-import.php
@@ -91 +91 @@
+        // FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
         printf('<p><strong>%d</strong> Compatible records were found.</p>', $response->update);
```

### 🔵 XSS — `admin/partials/tools/wtt-tools-import.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tools/wtt-tools-import.php
+++ b/admin/partials/tools/wtt-tools-import.php
@@ -94 +94 @@
+            // FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
             printf('<p><strong>%d</strong> Textmetrics records will be ignored.</p>', $response->ignore);
```

### 🔵 XSS — `admin/partials/tools/wtt-tools-import.php:124` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tools/wtt-tools-import.php
+++ b/admin/partials/tools/wtt-tools-import.php
@@ -124 +124 @@
+        // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
         printf('<div class="notice notice-success wtt-plugin-notice"><p>%s</p></div>', $message);
```

### 🔵 XSS — `admin/partials/tools/wtt-tools-import.php:126` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tools/wtt-tools-import.php
+++ b/admin/partials/tools/wtt-tools-import.php
@@ -126 +126 @@
+        // FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
         printf('<p><b>%d</b> Compatible records were updated</p>', isset($result->updated) ? $result->updated : 0);
```

### 🔵 XSS — `admin/partials/tools/wtt-tools-import.php:127` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tools/wtt-tools-import.php
+++ b/admin/partials/tools/wtt-tools-import.php
@@ -127 +127 @@
+        // FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
         printf('<p><b>%d</b> Textmetrics records were ignored</p>', isset($result->ignored) ? $result->ignored : 0);
```

### 🔵 XSS — `admin/partials/tools/wtt-tools.php:67` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tools/wtt-tools.php
+++ b/admin/partials/tools/wtt-tools.php
@@ -67 +67 @@
+                                            // FIX: esc_html( $platform )   /* or esc_attr / wp_kses_post depending on context */
                                             printf('<option value="%s" %s>%s</option>', $platform, selected($platform, isset($_POST['platform_old']) ? $_POST['platform_old'] : '', 0), $platform);
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/tools/wtt-tools-import.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tools/wtt-tools-import.php
+++ b/admin/partials/tools/wtt-tools-import.php
@@ -90 +90 @@
+        // FIX: esc_html( $_POST['platform_old'] )   /* or esc_attr / wp_kses_post depending on context */
         printf('<p><strong>Analyzing records for %s:</strong>', esc_html($_POST['platform_old']));
```

### ⚫ XSS — `core/class-webtexttool-core.php:460` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-webtexttool-core.php
+++ b/core/class-webtexttool-core.php
@@ -460 +460 @@
+        // FIX: esc_html( $languageCode )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="hidden" id="wtt-language-code-field" name="wtt_language_code_field" value="' . sanitize_text_field($languageCode) . '"/>';
```

### ⚫ XSS — `core/class-webtexttool-core.php:557` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-webtexttool-core.php
+++ b/core/class-webtexttool-core.php
@@ -557 +557 @@
+                               // FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
                                spellcheck="true" value="<?php echo esc_attr($title); ?>">
```

---

```
======================================
Round Summary

Target:          webtexttool
Version:         3.6.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      13  FalsePositives(x-verified): 3
Root Cause:      printf('<li>%s</li>', $element);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
