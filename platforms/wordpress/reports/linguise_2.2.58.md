# Vulnerability Scan Report — `linguise` v2.2.58

- Generated: 2026-07-25 15:21:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9c076301eee261c8e479e2326ba537101ba843c2d4d086fa2bb6038c7207fd46`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 6 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `linguise.php:265` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/linguise.php
+++ b/linguise.php
@@ -265 +265 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 error_log(print_r($data, true));
```

### 🟢 PATH_TRAVERSAL — `linguise.php:311` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/linguise.php
+++ b/linguise.php
@@ -311 +311 @@
+// FIX: sanitize_file_name( basename( $success ) ) + base-dir containment check
 $success = rename($data_folder_in_script_folder, $data_folder_in_upload_folder);
```

### 🟢 PATH_TRAVERSAL — `linguise.php:326` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/linguise.php
+++ b/linguise.php
@@ -326 +326 @@
+// FIX: sanitize_file_name( basename( $htaccess_made ) ) + base-dir containment check
 $htaccess_made = file_put_contents($data_folder . DIRECTORY_SEPARATOR . '.htaccess', 'deny from all');
```

### 🟢 PATH_TRAVERSAL — `linguise.php:331` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/linguise.php
+++ b/linguise.php
@@ -331 +331 @@
+// FIX: sanitize_file_name( basename( $index_html_made ) ) + base-dir containment check
 $index_html_made = file_put_contents($data_folder . DIRECTORY_SEPARATOR . 'index.html', '');
```

### 🟢 OPEN_REDIRECT — `src/frontend/redirector.php:218` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/src/frontend/redirector.php
+++ b/src/frontend/redirector.php
@@ -218 +218 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $final_url, home_url() ) )
 header('Location: ' . $final_url, true, 302);
```

### 🟢 HEADER_INJECTION — `src/frontend/redirector.php:218` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/frontend/redirector.php
+++ b/src/frontend/redirector.php
@@ -218 +218 @@
+// FIX: strip CR/LF and sanitize before header( $final_url )
 header('Location: ' . $final_url, true, 302);
```

### ⚪ HEADER_INJECTION — `linguise.php:790` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/linguise.php
+++ b/linguise.php
@@ -790 +790 @@
+            // FIX: strip CR/LF and sanitize before header( $current_lang )
             setcookie('linguise_lang', $current_lang, time() + MONTH_IN_SECONDS, '/', COOKIE_DOMAIN);
```

---

```
======================================
Round Summary

Target:          linguise
Version:         2.2.58
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      error_log(print_r($data, true));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
