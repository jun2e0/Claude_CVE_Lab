# Vulnerability Scan Report — `order-tracking` v3.5.3

- Generated: 2026-08-09 22:35:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ee4f9ef9ebfce221616f53f411f14803b1e122540477899f13f2010f95c437d5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 5 |
| 🔵 inconclusive_authgated | 13 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/Customer.class.php:183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/Customer.class.php
+++ b/includes/Customer.class.php
@@ -183 +183 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded_file = wp_handle_upload( $_FILES[ $input_name ], $args );
```

### 🟠 FILE_UPLOAD — `includes/Import.class.php:628` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/Import.class.php
+++ b/includes/Import.class.php
@@ -628 +628 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             if ( ! move_uploaded_file($_FILES[ $field_name ]['tmp_name'], $target_path ) ) {
```

### 🟠 FILE_UPLOAD — `includes/Order.class.php:489` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/Order.class.php
+++ b/includes/Order.class.php
@@ -489 +489 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded_file = wp_handle_upload( $_FILES[ $input_name ], $args );
```

### 🟠 FILE_UPLOAD — `includes/SalesRep.class.php:202` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/SalesRep.class.php
+++ b/includes/SalesRep.class.php
@@ -202 +202 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded_file = wp_handle_upload( $_FILES[ $input_name ], $args );
```

### 🟡 LFI — `includes/Order.class.php:274` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Order.class.php
+++ b/includes/Order.class.php
@@ -274 +274 @@
+// FIX: use an allowlist; validate_file($json_response) and restrict to a known base dir
 $json_response = file_get_contents( $url );
```

### 🔵 XSS — `includes/Export.class.php:103` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -103 +103 @@
+										// FIX: esc_html( $_POST['type-of-record'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="radio" name="type-of-record" value="order" id="type-of-record-order" <?php echo $_POST['type-of-record'] == 'order' ? 'checked' : ''; ?>>
```

### 🔵 XSS — `includes/Export.class.php:108` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -108 +108 @@
+										// FIX: esc_html( $_POST['type-of-record'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="radio" name="type-of-record" value="customer" id="type-of-record-customer" <?php echo $_POST['type-of-record'] == 'customer' ? 'checked' : ''; ?>>
```

### 🔵 XSS — `includes/Export.class.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -113 +113 @@
+										// FIX: esc_html( $_POST['type-of-record'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="radio" name="type-of-record" value="sales-rep" id="type-of-record-sales-rep" <?php echo $_POST['type-of-record'] == 'sales-rep' ? 'checked' : ''; ?>>
```

### 🔵 XSS — `includes/Export.class.php:121` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -121 +121 @@
+						// FIX: esc_html( $_POST['type-of-record'] )   /* or esc_attr / wp_kses_post depending on context */
 						<tr class="row by-status <?php echo $_POST['type-of-record'] != 'order' ? 'ewd-otp-hidden' : ''; ?>" >
```

### 🔵 XSS — `includes/Export.class.php:127` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -127 +127 @@
+											// FIX: esc_html( $record )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="checkbox" name="order-by-status[]" value="<?php echo $record->status;?>" id="type-of-record-<?php echo $record->status;?>" <?php echo isset($_POST['order-by-status']) && in_array($record->status, $_POST['order-by-status']) ? 'checked' : ''; ?>>
```

### 🔵 XSS — `includes/Export.class.php:136` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -136 +136 @@
+						// FIX: esc_html( $_POST['type-of-record'] )   /* or esc_attr / wp_kses_post depending on context */
 						<tr class="row date-range <?php echo $_POST['type-of-record'] != 'order' ? 'ewd-otp-hidden' : ''; ?>">
```

### 🔵 XSS — `includes/Export.class.php:141` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -141 +141 @@
+										// FIX: esc_html( $_POST['date_range'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="radio" name="date_range" value="today" id="date-range-today" <?php echo isset( $_POST['date_range'] ) && 'today' == $_POST['date_range'] ? 'checked' : ''; ?>>
```

### 🔵 XSS — `includes/Export.class.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -146 +146 @@
+										// FIX: esc_html( $_POST['date_range'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="radio" name="date_range" value="week" id="date-range-week" <?php echo isset( $_POST['date_range'] ) && 'week' == $_POST['date_range'] ? 'checked' : ''; ?>>
```

### 🔵 XSS — `includes/Export.class.php:151` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -151 +151 @@
+										// FIX: esc_html( $_POST['date_range'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="radio" name="date_range" value="past" id="date-range-past" <?php echo isset( $_POST['date_range'] ) && 'past' == $_POST['date_range'] ? 'checked' : ''; ?>>
```

### 🔵 XSS — `includes/Export.class.php:156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -156 +156 @@
+									// FIX: esc_html( $_POST['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="date" name="start_date" id="date-range-from" value="<?php echo isset( $_POST['start_date'] ) ? esc_attr__( $_POST['start_date'] ) : ''; ?>">
```

### 🔵 XSS — `includes/Export.class.php:158` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -158 +158 @@
+									// FIX: esc_html( $_POST['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="date" name="end_date" id="date-range-to" value="<?php echo isset( $_POST['end_date'] ) ? esc_attr__( $_POST['end_date'] ) : ''; ?>">
```

### 🔵 XSS — `includes/Export.class.php:163` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -163 +163 @@
+						// FIX: esc_html( $_POST['type-of-record'] )   /* or esc_attr / wp_kses_post depending on context */
 						<tr class="row customer-list <?php echo $_POST['type-of-record'] != 'order' ? 'ewd-otp-hidden' : ''; ?>">
```

### 🔵 XSS — `includes/Export.class.php:179` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Export.class.php
+++ b/includes/Export.class.php
@@ -179 +179 @@
+						// FIX: esc_html( $_POST['type-of-record'] )   /* or esc_attr / wp_kses_post depending on context */
 						<tr class="row sales-rep-list <?php echo $_POST['type-of-record'] != 'order' ? 'ewd-otp-hidden' : ''; ?>">
```

### 🔶 FILE_UPLOAD — `includes/Customer.class.php:172` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in handle_file_upload (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Import.class.php:575` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in handle_spreadsheet_upload (reach=ADMIN) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/AdminCustomFields.class.php:236` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=ewd-otp-custom-fields, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/ReviewAsk.class.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=ewd-otp-installation-time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/template-functions.php:449` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=ewd_otp_debugging, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/template-functions.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/template-functions.php
+++ b/includes/template-functions.php
@@ -408 +408 @@
+	// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 	$raw_post_data = file_get_contents('php://input');
```

### ⚫ XSS — `includes/WP_List_Table.OrdersTable.class.php:351` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/WP_List_Table.OrdersTable.class.php
+++ b/includes/WP_List_Table.OrdersTable.class.php
@@ -351 +351 @@
+				// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="status" value="<?php echo esc_attr( sanitize_text_field( $_GET['status'] ) ); ?>"/>
```

---

```
======================================
Round Summary

Target:          order-tracking
Version:         3.5.3
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      23  FalsePositives(x-verified): 2
Root Cause:      $uploaded_file = wp_handle_upload( $_FILES[ $input_name ], $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
