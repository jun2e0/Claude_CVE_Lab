# Vulnerability Scan Report — `bp-xprofile-custom-field-types` v1.3.1

- Generated: 2026-07-26 14:06:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `665c635b716464d39dc9597d2e895cb5910fb346807962e7c1208db2704bcaa0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/field-types/class-field-type-multi-select-taxonomy.php:116` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/field-types/class-field-type-multi-select-taxonomy.php
+++ b/src/field-types/class-field-type-multi-select-taxonomy.php
@@ -116 +116 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'bp_get_the_profile_field_multiselect_custom_taxonomy', $html, $args['type'], $terms_selected, $this->field_obj->id ); // phpcs:ignore
```

### 🟠 FILE_UPLOAD — `src/handlers/class-field-upload-helper.php:238` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/src/handlers/class-field-upload-helper.php
+++ b/src/handlers/class-field-upload-helper.php
@@ -238 +238 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded_file   = wp_handle_upload( $_FILES[ 'field_' . $field_id ] );
```

### 🟢 DESERIALIZE — `src/field-types/class-field-type-multi-select-post-type.php:91` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/src/field-types/class-field-type-multi-select-post-type.php
+++ b/src/field-types/class-field-type-multi-select-post-type.php
@@ -91 +91 @@
+// FIX: json_decode($posts_selected) OR unserialize($posts_selected, ['allowed_classes' => false])
 $posts_selected     = maybe_unserialize( \BP_XProfile_ProfileData::get_value_byid( $this->field_obj->id, $args['user_id'] ) );
```

### 🟢 DESERIALIZE — `src/field-types/class-field-type-multi-select-taxonomy.php:90` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/src/field-types/class-field-type-multi-select-taxonomy.php
+++ b/src/field-types/class-field-type-multi-select-taxonomy.php
@@ -90 +90 @@
+// FIX: json_decode($terms_selected) OR unserialize($terms_selected, ['allowed_classes' => false])
 $terms_selected    = maybe_unserialize( \BP_XProfile_ProfileData::get_value_byid( $this->field_obj->id, $args['user_id'] ) );
```

---

```
======================================
Round Summary

Target:          bp-xprofile-custom-field-types
Version:         1.3.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo apply_filters( 'bp_get_the_profile_field_multiselect_custom_taxonomy', $htm
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
