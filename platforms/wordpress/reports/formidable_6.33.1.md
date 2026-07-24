# Vulnerability Scan Report — `formidable` v6.33.1

- Generated: 2026-07-24 17:18:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `106c4db93ed8dce35c8849c3ee1cd721fe8bd9c083adcf664794fcaf8a7a1002`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 RCE — `classes/helpers/FrmAppHelper.php:3202` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/helpers/FrmAppHelper.php
+++ b/classes/helpers/FrmAppHelper.php
@@ -3202 +3202 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $function_name ) + allowlist
 return call_user_func_array( $function_name, $args );
```

### 🟢 SQLI — `classes/models/FrmDb.php:713` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $cache_key/$query)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/classes/models/FrmDb.php
+++ b/classes/models/FrmDb.php
@@ -713 +713 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $query, OBJECT_K ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 SQLI — `classes/models/FrmEntry.php:501` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/classes/models/FrmEntry.php
+++ b/classes/models/FrmEntry.php
@@ -501 +501 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $entry )   /* never interpolate raw */
 $entry = $wpdb->get_row( $query ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚪ RCE — `classes/helpers/FrmAppHelper.php:907` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/helpers/FrmAppHelper.php
+++ b/classes/helpers/FrmAppHelper.php
@@ -907 +907 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 		$value = call_user_func( $sanitize, $value );
```

### ⚪ XSS — `classes/helpers/FrmAppHelper.php:1067` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/helpers/FrmAppHelper.php
+++ b/classes/helpers/FrmAppHelper.php
@@ -1067 +1067 @@
+		// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 		echo self::kses( $value, $allowed ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ RCE — `classes/helpers/FrmAppHelper.php:2472` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/helpers/FrmAppHelper.php
+++ b/classes/helpers/FrmAppHelper.php
@@ -2472 +2472 @@
+						// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value[ $k ] ) + allowlist
 						$value[ $k ] = call_user_func( $original_function, $v );
```

### ⚪ RCE — `classes/helpers/FrmAppHelper.php:2480` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/helpers/FrmAppHelper.php
+++ b/classes/helpers/FrmAppHelper.php
@@ -2480 +2480 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 			$value = call_user_func( $function, $value );
```

## Cross-verified false positives

### ⚫ XSS — `classes/helpers/FrmAppHelper.php:1524` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/helpers/FrmAppHelper.php
+++ b/classes/helpers/FrmAppHelper.php
@@ -1524 +1524 @@
+				// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 				echo ' ' . esc_attr( $key ) . '="' . esc_attr( $value ) . '"';
```

### ⚫ XSS — `classes/helpers/FrmEntriesHelper.php:731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/helpers/FrmEntriesHelper.php
+++ b/classes/helpers/FrmEntriesHelper.php
@@ -731 +731 @@
+						// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 						echo 'data-' . esc_attr( $data ) . '="' . esc_attr( $value ) . '" ';
```

### ⚫ XSS — `stripe/models/FrmStrpLiteAuth.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/stripe/models/FrmStrpLiteAuth.php
+++ b/stripe/models/FrmStrpLiteAuth.php
@@ -259 +259 @@
+			// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="frmintent' . esc_attr( $form->id ) . '[]" value="' . esc_attr( $id ) . '" data-action="' . esc_attr( $action ) . '" />';
```

---

```
======================================
Round Summary

Target:          formidable
Version:         6.33.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      return call_user_func_array( $function_name, $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
