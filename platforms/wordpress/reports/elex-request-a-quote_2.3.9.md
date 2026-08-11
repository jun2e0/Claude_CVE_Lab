# Vulnerability Scan Report — `elex-request-a-quote` v2.3.9

- Generated: 2026-08-11 05:52:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b5df7ec30bcb46e24ecd1f93a56526f06da42ccd9e4fa4ff917beb1743000487`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 28 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:858` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -858 +858 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_first_name']['name'], null, file_get_contents( $files['billing_first_name']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:858` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -858 +858 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_first_name']['name'], null, file_get_contents( $files['billing_first_name']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:869` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -869 +869 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_last_name']['name'], null, file_get_contents( $files['billing_last_name']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:869` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -869 +869 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_last_name']['name'], null, file_get_contents( $files['billing_last_name']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:880` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -880 +880 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_company']['name'], null, file_get_contents( $files['billing_company']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:880` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -880 +880 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_company']['name'], null, file_get_contents( $files['billing_company']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:891` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -891 +891 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_email']['name'], null, file_get_contents( $files['billing_email']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:891` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -891 +891 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_email']['name'], null, file_get_contents( $files['billing_email']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:902` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -902 +902 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_phone']['name'], null, file_get_contents( $files['billing_phone']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:902` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -902 +902 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_phone']['name'], null, file_get_contents( $files['billing_phone']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:913` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -913 +913 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_address_1']['name'], null, file_get_contents( $files['billing_address_1']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:913` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -913 +913 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_address_1']['name'], null, file_get_contents( $files['billing_address_1']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:924` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -924 +924 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_address_2']['name'], null, file_get_contents( $files['billing_address_2']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:924` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -924 +924 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_address_2']['name'], null, file_get_contents( $files['billing_address_2']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:935` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -935 +935 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_city']['name'], null, file_get_contents( $files['billing_city']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:935` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -935 +935 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_city']['name'], null, file_get_contents( $files['billing_city']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:946` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -946 +946 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_state']['name'], null, file_get_contents( $files['billing_state']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:946` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -946 +946 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_state']['name'], null, file_get_contents( $files['billing_state']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:957` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -957 +957 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_postcode']['name'], null, file_get_contents( $files['billing_postcode']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:957` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -957 +957 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_postcode']['name'], null, file_get_contents( $files['billing_postcode']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:968` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -968 +968 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_country']['name'], null, file_get_contents( $files['billing_country']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:968` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -968 +968 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['billing_country']['name'], null, file_get_contents( $files['billing_country']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:1010` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -1010 +1010 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['default']['name'], null, file_get_contents( $files['default']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:1010` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -1010 +1010 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['default']['name'], null, file_get_contents( $files['default']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:1032` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -1032 +1032 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files['default']['name'], null, file_get_contents( $files['default']['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:1032` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -1032 +1032 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files['default']['name'], null, file_get_contents( $files['default']['tmp_name'] ) );
```

### 🟢 LFI — `src/Quotelist/Models/QuoteListModel.php:1049` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -1049 +1049 @@
+// FIX: use an allowlist; validate_file($elex_raq_upload_file_return) and restrict to a known base dir
 $elex_raq_upload_file_return = wp_upload_bits( $files[ 'default_' . $count ]['name'], null, file_get_contents( $files[ 'default_' . $count ]['tmp_name'] ) );
```

### 🟢 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:1049` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $files/$formdata)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/src/Quotelist/Models/QuoteListModel.php
+++ b/src/Quotelist/Models/QuoteListModel.php
@@ -1049 +1049 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $elex_raq_upload_file_return = wp_upload_bits( $files[ 'default_' . $count ]['name'], null, file_get_contents( $files[ 'default_' . $count ]['tmp_name'] ) );
```

### 🔶 FILE_UPLOAD — `src/Quotelist/Models/QuoteListModel.php:978` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in elex_raq_add_order_comments (reach=AJAX-NOPRIV) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/HelpAndSupport/HelpAndSupportController.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/HelpAndSupport/HelpAndSupportController.php
+++ b/src/HelpAndSupport/HelpAndSupportController.php
@@ -167 +167 @@
+		// FIX: esc_html( $_POST['send-system-info-textarea-raq'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo ( wp_kses_post( $_POST['send-system-info-textarea-raq'] ) );
```

---

```
======================================
Round Summary

Target:          elex-request-a-quote
Version:         2.3.9
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      29  FalsePositives(x-verified): 1
Root Cause:      $elex_raq_upload_file_return = wp_upload_bits( $files['billing_first_name']['nam
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
