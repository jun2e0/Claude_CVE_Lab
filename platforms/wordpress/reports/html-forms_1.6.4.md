# Vulnerability Scan Report — `html-forms` v1.6.4

- Generated: 2026-07-27 00:55:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `95e61603f3aaa1baeb238a2ec6f1557e022a11e6a6ac62d364192fac2072ea02`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `src/functions.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $form_id_or_slug)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/src/functions.php
+++ b/src/functions.php
@@ -71 +71 @@
+// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 $settings = (array) maybe_unserialize( $post_meta['_hf_settings'][0] );
```

### 🔵 RCE — `src/admin/class-table.php:252` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/admin/class-table.php
+++ b/src/admin/class-table.php
@@ -252 +252 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 				return call_user_func_array( array( $this, $method ), array( $forms ) );
```

## Cross-verified false positives

### ⚫ XSS — `views/page-overview.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/page-overview.php
+++ b/views/page-overview.php
@@ -24 +24 @@
+            // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
             printf(' <span class="subtitle">' . __('Search results for &#8220;%s&#8221;') . '</span>', sanitize_text_field( $_GET['s'] ) );
```

### ⚫ XSS — `views/page-overview.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/page-overview.php
+++ b/views/page-overview.php
@@ -32 +32 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_GET['page'] ); ?>" />
```

### ⚫ XSS — `views/page-overview.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/page-overview.php
+++ b/views/page-overview.php
@@ -34 +34 @@
+            // FIX: esc_html( $_GET['post_status'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="post_status" value="<?php echo esc_attr( $_GET['post_status'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          html-forms
Version:         1.6.4
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      $settings = (array) maybe_unserialize( $post_meta['_hf_settings'][0] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
