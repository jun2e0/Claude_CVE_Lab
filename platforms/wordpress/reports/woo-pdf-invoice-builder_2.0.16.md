# Vulnerability Scan Report — `woo-pdf-invoice-builder` v2.0.16

- Generated: 2026-09-01 06:53:35Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a86d0b61efb873dc4ddd52ce097785eb6fff28bd38fbfbfd28bcd64130d1ff5c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 8 |
| 🟣 authz_review | 10 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 10 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 7 |

> Knowledge base has 22 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `woocommerce-pdf-invoice-ajax.php:862` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woocommerce-pdf-invoice-ajax.php
+++ b/woocommerce-pdf-invoice-ajax.php
@@ -862 +862 @@
+// FIX: esc_html( $generator )   /* or esc_attr / wp_kses_post depending on context */
 echo $generator->GetOutput();
```

### 🟡 LFI — `woocommerce-pdf-invoice-ajax.php:754` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/woocommerce-pdf-invoice-ajax.php
+++ b/woocommerce-pdf-invoice-ajax.php
@@ -754 +754 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile($path);
```

### 🟢 HEADER_INJECTION — `woocommerce-pdf-invoice-ajax.php:859` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/woocommerce-pdf-invoice-ajax.php
+++ b/woocommerce-pdf-invoice-ajax.php
@@ -859 +859 @@
+// FIX: strip CR/LF and sanitize before header( $generator )
 header("Content-disposition: attachment; filename=".basename($generator->GetFileName()).'.pdf');
```

### 🔵 FILE_UPLOAD — `woocommerce-pdf-invoice-ajax.php:1104` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocommerce-pdf-invoice-ajax.php
+++ b/woocommerce-pdf-invoice-ajax.php
@@ -1104 +1104 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (!move_uploaded_file($uploadedFile['tmp_name'], $filePath)) {
```

### ⚪ LFI — `template-importer.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/template-importer.php
+++ b/template-importer.php
@@ -15 +15 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content= file_get_contents($_FILES['files']['tmp_name']);
```

### ⚪ OPTIONS_WRITE — `woocommerce-pdf-invoice-ajax.php:77` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/woocommerce-pdf-invoice-ajax.php
+++ b/woocommerce-pdf-invoice-ajax.php
@@ -77 +77 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option($invoiceId. '_rednao_pdf_invoice_number',apply_filters('wcpdfi_update_latest_invoice_number',$nextNumber,$invoiceId));
```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax Save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_remind_me`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax RemindMeLater() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_dont_show_again`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax DontShowAgain() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_diagnose_error`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax DiagnoseError() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_dont_show_again_nl`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax DontShowNewsletter() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_email_pdf`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax EmailPDF() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_delete_pdf`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax DeletePDF() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_save_next_number`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax SaveNextNumber() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_ai_upload_temp_image`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax AIUploadTempImage() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rednao_wcpdfinv_onboarding_completed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax OnboardingCompleted() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `ImportExport/TemplateImporter.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from FILES in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `compatibility/RemoveGlobalInvoiceNumbers.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_rednao_pdf_invoice_number, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-pdf-invoice-ajax.php:617` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wopdfinv_stage, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:333` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler EmailPDF is [ANY-LOGGED-IN? | CRITICAL] with guard=pdfi_manage_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:906` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler GetFieldPreview is [ANY-LOGGED-IN? | CRITICAL] with guard=rnwcinv_savenonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:208` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ManageView is [ANY-LOGGED-IN? | HIGH] with guard=pdfi_manage_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:278` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler DeletePDF is [ANY-LOGGED-IN? | HIGH] with guard=delete_ and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `woocommerce-pdf-invoice-ajax.php:731` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler Export is [ANY-LOGGED-IN? | HIGH] with guard=rnwcinv_savenonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `PDFPreview.php:4` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/PDFPreview.php
+++ b/PDFPreview.php
@@ -4 +4 @@
+// FIX: use an allowlist; validate_file($rest_json) and restrict to a known base dir
 $rest_json = file_get_contents("php://input");
```

### ⚫ SQLI — `pages/custom_field_list.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/custom_field_list.php
+++ b/pages/custom_field_list.php
@@ -34 +34 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query($wpdb->prepare('delete from '.RednaoWooCommercePDFInvoice::$CUSTOM_FIELDS_TABLE.' where custom_field_id=%d',$id));
```

### ⚫ SQLI — `pages/invoice_builder.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/invoice_builder.php
+++ b/pages/invoice_builder.php
@@ -183 +183 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $invoiceData )   /* never interpolate raw */
     $invoiceData = $wpdb->get_results($wpdb->prepare("SELECT invoice_id,attach_to,name,options,type,html,extensions,conditions,pages,my_account_download,my_account_download_text,create_when,order_actions FROM ".RednaoWooCommercePDFInvoice::$INVOICE_TABLE." WHERE invoice_id=%s",$_GET['id']));
```

### ⚫ SQLI — `pages/invoice_list.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/invoice_list.php
+++ b/pages/invoice_list.php
@@ -35 +35 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $template )   /* never interpolate raw */
                         $template = $wpdb->get_row($wpdb->prepare('SELECT * FROM ' . RednaoWooCommercePDFInvoice::$INVOICE_TABLE . ' WHERE invoice_id = %d', $invoiceId));
```

### ⚫ SQLI — `pages/invoice_list.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/invoice_list.php
+++ b/pages/invoice_list.php
@@ -90 +90 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare('delete from ' . RednaoWooCommercePDFInvoice::$INVOICE_TABLE . ' where invoice_id=%d', $invoiceId));
```

### ⚫ SQLI — `woocommerce-pdf-invoice-ajax.php:737` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocommerce-pdf-invoice-ajax.php
+++ b/woocommerce-pdf-invoice-ajax.php
@@ -737 +737 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $invoiceData )   /* never interpolate raw */
         $invoiceData=$wpdb->get_row("select extensions,conditions,attach_to,invoice_id,name,options,type,html,pages from ".RednaoWooCommercePDFInvoice::$INVOICE_TABLE." where invoice_id=".intval($_POST['pageId']));
```

### ⚫ PHP_OBJECT_INJECTION — `PDFGenerator.php:671` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=woopdfinvoicecount, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-pdf-invoice-builder
Version:         2.0.16
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 7
Root Cause:      echo $generator->GetOutput();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
