# Vulnerability Scan Report — `advanced-iframe` v2026.2

- Generated: 2026-07-29 06:49:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `40491cf61319c662215fa7531ffaf4c56f76ea79cadba382a6e0fee66edd7874`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `advanced-iframe.php:1362` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/advanced-iframe.php
+++ b/advanced-iframe.php
@@ -1362 +1362 @@
+            // FIX: esc_html( $dom )   /* or esc_attr / wp_kses_post depending on context */
             echo $dom->saveHTML($xpath_resultset->item(0));
```

### 🟠 XSS — `advanced-iframe.php:1372` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/advanced-iframe.php
+++ b/advanced-iframe.php
@@ -1372 +1372 @@
+          // FIX: esc_html( $overflow )   /* or esc_attr / wp_kses_post depending on context */
           echo 'html, body { margin: 0px !important; padding: 0px !important;' . $overflow . ' }';
```

### 🟠 XSS — `advanced-iframe.php:1447` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/advanced-iframe.php
+++ b/advanced-iframe.php
@@ -1447 +1447 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo $result;
```

### 🟠 LFI — `includes/advanced-iframe-main-helper.php:303` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $value)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/advanced-iframe-main-helper.php
+++ b/includes/advanced-iframe-main-helper.php
@@ -303 +303 @@
+      // FIX: use an allowlist; validate_file($csv) and restrict to a known base dir
       $csv = file_get_contents($fileName) . $name . "," . $value . "," . $time . "\n";
```

### 🟢 XSS — `advanced-iframe.php:1429` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/advanced-iframe.php
+++ b/advanced-iframe.php
@@ -1429 +1429 @@
+// FIX: esc_html( $entry )   /* or esc_attr / wp_kses_post depending on context */
 echo $entry->base;
```

### 🟢 PATH_TRAVERSAL — `includes/advanced-iframe-admin-functions.php:1397` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $config_id)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/advanced-iframe-admin-functions.php
+++ b/includes/advanced-iframe-admin-functions.php
@@ -1397 +1397 @@
+// FIX: sanitize_file_name( basename( $filename ) ) + base-dir containment check
 @unlink($filename);
```

### 🟢 PATH_TRAVERSAL — `includes/advanced-iframe-main-helper.php:304` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $value)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/advanced-iframe-main-helper.php
+++ b/includes/advanced-iframe-main-helper.php
@@ -304 +304 @@
+// FIX: sanitize_file_name( basename( $fileName ) ) + base-dir containment check
 file_put_contents($fileName, $csv, LOCK_EX);
```

### 🟢 LFI — `includes/advanced-iframe-main-prepare.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/advanced-iframe-main-prepare.php
+++ b/includes/advanced-iframe-main-prepare.php
@@ -64 +64 @@
+// FIX: use an allowlist; validate_file($html_js) and restrict to a known base dir
 $html_js .= trim(file_get_contents($post_js_filename));
```

### ⚪ LFI — `advanced-iframe.php:955` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/advanced-iframe.php
+++ b/advanced-iframe.php
@@ -955 +955 @@
+        // FIX: use an allowlist; validate_file($minifiedContent) and restrict to a known base dir
         $minifiedContent = @file_get_contents($url, false, stream_context_create($postdata));
```

### ⚪ LFI — `advanced-iframe.php:988` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/advanced-iframe.php
+++ b/advanced-iframe.php
@@ -988 +988 @@
+        // FIX: use an allowlist; validate_file($minifiedContent) and restrict to a known base dir
         $minifiedContent = @file_get_contents($url, false, stream_context_create($postdata));
```

## Cross-verified false positives

### ⚫ XSS — `advanced-iframe.php:827` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/advanced-iframe.php
+++ b/advanced-iframe.php
@@ -827 +827 @@
+            // FIX: esc_html( $ai_show_id_only )   /* or esc_attr / wp_kses_post depending on context */
             echo '<script type="text/javascript">var ai_show_id_only = "' . esc_js($ai_show_id_only) . '"</script>';
```

---

```
======================================
Round Summary

Target:          advanced-iframe
Version:         2026.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      echo $dom->saveHTML($xpath_resultset->item(0));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
