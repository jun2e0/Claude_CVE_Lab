# Vulnerability Scan Report — `testimonial-free` v3.1.16

- Generated: 2026-07-28 01:51:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `203f8411b9e482524a10674dbc925ad22ab1f8c94bc7308ce71b4d290c43c499`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `src/Frontend/Views/partials/submit-form.php:93` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Frontend/Views/partials/submit-form.php
+++ b/src/Frontend/Views/partials/submit-form.php
@@ -93 +93 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = media_handle_upload( $file, $pid );
```

### 🟢 RCE — `src/Admin/Views/Framework/Classes/metabox.class.php:476` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Admin/Views/Framework/Classes/metabox.class.php
+++ b/src/Admin/Views/Framework/Classes/metabox.class.php
@@ -476 +476 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `src/Admin/Views/Framework/Classes/metabox.class.php:502` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Admin/Views/Framework/Classes/metabox.class.php
+++ b/src/Admin/Views/Framework/Classes/metabox.class.php
@@ -502 +502 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🔵 RCE — `src/Admin/Views/Framework/Classes/metabox.class.php:466` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Views/Framework/Classes/metabox.class.php
+++ b/src/Admin/Views/Framework/Classes/metabox.class.php
@@ -466 +466 @@
+												// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $field_id ] ) + allowlist
 												$data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
```

### 🔵 RCE — `src/Admin/Views/Framework/Classes/metabox.class.php:493` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Views/Framework/Classes/metabox.class.php
+++ b/src/Admin/Views/Framework/Classes/metabox.class.php
@@ -493 +493 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $field_id ] ) + allowlist
 									$data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
```

### ⚪ DESERIALIZE — `src/Includes/Import_Export.php:163` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Includes/Import_Export.php
+++ b/src/Includes/Import_Export.php
@@ -163 +163 @@
+	// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 	public function maybe_unserialize( $data, $options = array() ) {
```

### ⚪ DESERIALIZE — `src/Includes/Import_Export.php:167` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Includes/Import_Export.php
+++ b/src/Includes/Import_Export.php
@@ -167 +167 @@
+			// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 			return unserialize( $data, $options ); // phpcs:ignore -- dissallowed any classes.
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Views/Framework/functions/actions.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spftestimonial-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax spftestimonial_import_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Views/Framework/functions/actions.php:150` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spftestimonial-reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax spftestimonial_reset_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Includes/Import_Export.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Includes/Import_Export.php
+++ b/src/Includes/Import_Export.php
@@ -149 +149 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($export, JSON_PRETTY_PRINT);
```

---

```
======================================
Round Summary

Target:          testimonial-free
Version:         3.1.16
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      $attach_id = media_handle_upload( $file, $pid );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
