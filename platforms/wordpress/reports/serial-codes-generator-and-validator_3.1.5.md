# Vulnerability Scan Report — `serial-codes-generator-and-validator` v3.1.5

- Generated: 2026-09-25 03:11:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8666722ecad1319309e3406ef2d8fbd9f0aacf8a8c4a5f8339791ca83b4901e5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🔶 axis_review | 14 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `sngmbhSerialcodesValidator_AdminSettings.php:456` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/sngmbhSerialcodesValidator_AdminSettings.php
+++ b/sngmbhSerialcodesValidator_AdminSettings.php
@@ -456 +456 @@
+		// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 		if (($handle = fopen($csvfile['tmp_name'], "r")) !== FALSE) {
```

### 🟠 PATH_TRAVERSAL — `sngmbhSerialcodesValidator_AdminSettings.php:534` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/sngmbhSerialcodesValidator_AdminSettings.php
+++ b/sngmbhSerialcodesValidator_AdminSettings.php
@@ -534 +534 @@
+			// FIX: sanitize_file_name( basename( $csvfile['tmp_name'] ) ) + base-dir containment check
 			@unlink($csvfile['tmp_name']);
```

### 🟠 FILE_DELETE — `sngmbhSerialcodesValidator_AdminSettings.php:534` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/sngmbhSerialcodesValidator_AdminSettings.php
+++ b/sngmbhSerialcodesValidator_AdminSettings.php
@@ -534 +534 @@
+			// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 			@unlink($csvfile['tmp_name']);
```

### 🟠 XSS — `sngmbhSerialcodesValidator_Downloads.php:313` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sngmbhSerialcodesValidator_Downloads.php
+++ b/sngmbhSerialcodesValidator_Downloads.php
@@ -313 +313 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo $data;
```

### 🟠 XSS — `vendors/phpqrcode/index.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/vendors/phpqrcode/index.php
+++ b/vendors/phpqrcode/index.php
@@ -72 +72 @@
-    echo '<img src="'.$PNG_WEB_DIR.basename($filename).'" /><hr/>';  
+    // FIX: esc_html( $PNG_WEB_DIR )   /* or esc_attr / wp_kses_post depending on context */
+    echo '<img src="'.$PNG_WEB_DIR.basename($filename).'" /><hr/>';
```

### 🟢 HEADER_INJECTION — `sngmbhSerialcodesValidator_Downloads.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/sngmbhSerialcodesValidator_Downloads.php
+++ b/sngmbhSerialcodesValidator_Downloads.php
@@ -297 +297 @@
+// FIX: strip CR/LF and sanitize before header( $start )
 header('Content-Range: bytes '.$start.'-'.$end.'/'.$size);
```

### 🟢 XSS — `vollstart_Ticket.php:396` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vollstart_Ticket.php
+++ b/vollstart_Ticket.php
@@ -396 +396 @@
+// FIX: esc_html( $ticket_start_date )   /* or esc_attr / wp_kses_post depending on context */
 echo $ticket_start_date;
```

### 🟢 XSS — `vollstart_Ticket.php:400` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vollstart_Ticket.php
+++ b/vollstart_Ticket.php
@@ -400 +400 @@
+// FIX: esc_html( $ticket_end_time )   /* or esc_attr / wp_kses_post depending on context */
 if (!empty($ticket_end_time)) echo " ".$ticket_end_time;
```

### ⚪ XSS — `sngmbhSerialcodesValidator_AdminSettings.php:2300` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sngmbhSerialcodesValidator_AdminSettings.php
+++ b/sngmbhSerialcodesValidator_AdminSettings.php
@@ -2300 +2300 @@
+			// FIX: esc_html( $ret )   /* or esc_attr / wp_kses_post depending on context */
 			if (empty($ret)) echo "-";
```

### ⚪ XSS — `sngmbhSerialcodesValidator_AdminSettings.php:2301` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sngmbhSerialcodesValidator_AdminSettings.php
+++ b/sngmbhSerialcodesValidator_AdminSettings.php
@@ -2301 +2301 @@
+			// FIX: esc_html( $ret )   /* or esc_attr / wp_kses_post depending on context */
 			else echo $ret;
```

### 🔶 SQL_INJECTION — `sngmbhSerialcodesValidator_AdminSettings.php:2425` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql_filtered reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `sngmbhSerialcodesValidator_AdminSettings.php:2431` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `sngmbh-serial-codes-validator.php:367` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:236` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_list, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:244` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_list_sale_restriction, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:256` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_is_ticket, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:262` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_ticket_start_date, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:267` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_ticket_start_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:272` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_ticket_end_date, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:277` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_ticket_end_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:283` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_is_ticket_info, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:295` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_is_RTL, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:301` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_list_formatter, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `woocommerce-hooks.php:307` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=sngmbh_serial_code_list_formatter_values, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `SNGMBH.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/SNGMBH.php
+++ b/SNGMBH.php
@@ -29 +29 @@
+				// FIX: use an allowlist; validate_file($putdata) and restrict to a known base dir
 				$putdata = fopen("php://input", "r");
```

### ⚫ XSS — `sngmbhSerialcodesValidator_AdminSettings.php:2326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sngmbhSerialcodesValidator_AdminSettings.php
+++ b/sngmbhSerialcodesValidator_AdminSettings.php
@@ -2326 +2326 @@
+// FIX: esc_html( $zeit )   /* or esc_attr / wp_kses_post depending on context */
 echo $zeit;
```

### ⚫ XSS — `sngmbhSerialcodesValidator_AdminSettings.php:2331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sngmbhSerialcodesValidator_AdminSettings.php
+++ b/sngmbhSerialcodesValidator_AdminSettings.php
@@ -2331 +2331 @@
+// FIX: esc_html( $basetimestamp )   /* or esc_attr / wp_kses_post depending on context */
 echo date("Y-m-d H:i:s", $basetimestamp);
```

---

```
======================================
Round Summary

Target:          serial-codes-generator-and-validator
Version:         3.1.5
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 3
Root Cause:      if (($handle = fopen($csvfile['tmp_name'], "r")) !== FALSE) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
