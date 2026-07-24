# Vulnerability Scan Report — `visual-form-builder` v3.1

- Generated: 2026-07-24 00:19:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fabbaca26eab57a21cd752a8c3a39b1dda60340550b2044eb28ef1a4aaa555b1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `public/class-email.php:157` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/public/class-email.php
+++ b/public/class-email.php
@@ -157 +157 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $uploaded_file = wp_handle_upload( $value, $upload_overrides );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-ajax.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:visual_form_builder_sort_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sort_field() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-ajax.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:visual_form_builder_create_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax create_field() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-ajax.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:visual_form_builder_delete_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_field() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-ajax.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:visual_form_builder_form_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax form_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-forms-edit.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-forms-edit.php
+++ b/admin/class-forms-edit.php
@@ -73 +73 @@
+					// FIX: esc_html( $_POST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="subtitle">' . sprintf( esc_html__( 'Search results for "%s"', 'visual-form-builder' ), esc_html( sanitize_text_field( wp_unslash( $_POST['s'] ) ) ) );
```

---

```
======================================
Round Summary

Target:          visual-form-builder
Version:         3.1
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $uploaded_file = wp_handle_upload( $value, $upload_overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
