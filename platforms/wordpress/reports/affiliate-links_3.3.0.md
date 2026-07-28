# Vulnerability Scan Report — `affiliate-links` v3.3.0

- Generated: 2026-07-28 01:56:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `04eb6225477ea2a6319f4b08758b7a9c00d3d6b850c12971bd955cc82735b6a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 RCE — `admin/class-affiliate-links-metabox.php:398` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/class-affiliate-links-metabox.php
+++ b/admin/class-affiliate-links-metabox.php
@@ -398 +398 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_callback ) + allowlist
 		return call_user_func( $sanitize_callback, wp_unslash( $_POST[ $field['name'] ] ) );
```

### 🟠 LFI — `pro/class-affiliate-links-pro-import-export.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/pro/class-affiliate-links-pro-import-export.php
+++ b/pro/class-affiliate-links-pro-import-export.php
@@ -62 +62 @@
+            // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
             $this->messages[ 'message' ] = sprintf( __( "This type file (.%s) not supported. Download only XML or CSV file", 'affiliate-links' ), $ext );
```

### 🟠 LFI — `pro/class-affiliate-links-pro-import-export.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/pro/class-affiliate-links-pro-import-export.php
+++ b/pro/class-affiliate-links-pro-import-export.php
@@ -83 +83 @@
+        // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
         $file   = file_get_contents( $_FILES[ 'file' ][ 'tmp_name' ] );
```

## Cross-verified false positives

### ⚫ LFI — `pro/class-affiliate-links-pro-import-export.php:252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pro/class-affiliate-links-pro-import-export.php
+++ b/pro/class-affiliate-links-pro-import-export.php
@@ -252 +252 @@
+        // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
         $file = fopen( 'php://output', 'w' );
```

### ⚫ XSS — `pro/views/html-admin-reports-range.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pro/views/html-admin-reports-range.php
+++ b/pro/views/html-admin-reports-range.php
@@ -41 +41 @@
+						       // FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 						       echo esc_attr( sanitize_text_field( wp_unslash( $_GET['start_date'] ) ) );
```

### ⚫ XSS — `pro/views/html-admin-reports-range.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pro/views/html-admin-reports-range.php
+++ b/pro/views/html-admin-reports-range.php
@@ -47 +47 @@
+						       // FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
 						       echo esc_attr( sanitize_text_field( wp_unslash( $_GET['end_date'] ) ) );
```

### ⚫ XSS — `pro/views/html-link-by-date.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pro/views/html-link-by-date.php
+++ b/pro/views/html-link-by-date.php
@@ -53 +53 @@
+												       // FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 												       echo esc_attr( $_GET['start_date'] );
```

### ⚫ XSS — `pro/views/html-link-by-date.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pro/views/html-link-by-date.php
+++ b/pro/views/html-link-by-date.php
@@ -59 +59 @@
+												       // FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
 												       echo esc_attr( $_GET['end_date'] );
```

### ⚫ XSS — `pro/views/html-link-cat-by-date.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pro/views/html-link-cat-by-date.php
+++ b/pro/views/html-link-cat-by-date.php
@@ -56 +56 @@
+												       // FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 												       echo esc_attr( $_GET['start_date'] );
```

### ⚫ XSS — `pro/views/html-link-cat-by-date.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pro/views/html-link-cat-by-date.php
+++ b/pro/views/html-link-cat-by-date.php
@@ -62 +62 @@
+												       // FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
 												       echo esc_attr( $_GET['end_date'] );
```

---

```
======================================
Round Summary

Target:          affiliate-links
Version:         3.3.0
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 7
Root Cause:      return call_user_func( $sanitize_callback, wp_unslash( $_POST[ $field['name'] ] 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
