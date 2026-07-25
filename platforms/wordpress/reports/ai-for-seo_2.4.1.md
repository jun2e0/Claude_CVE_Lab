# Vulnerability Scan Report — `ai-for-seo` v2.4.1

- Generated: 2026-07-25 05:13:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `72f5198433f8ee405aafe8af1889bdf522e510a0bae3b4baef08cc56057ffd40`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/core/helpers.php:3336` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $path)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/core/helpers.php
+++ b/includes/core/helpers.php
@@ -3336 +3336 @@
+// FIX: use an allowlist; validate_file($local_path) and restrict to a known base dir
 ? @file_get_contents( $local_path, false, $context )
```

### 🟢 LFI — `includes/core/posts.php:1566` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $content/$post_id)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/core/posts.php
+++ b/includes/core/posts.php
@@ -1566 +1566 @@
+// FIX: use an allowlist; validate_file($context) and restrict to a known base dir
 $context                        .= "The product has a price of '" . $product_price . "'. You must include this price in the metadata (meta-title, meta-description and social-media-description). ";
```

### 🟢 LFI — `includes/core/posts.php:1575` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $content/$post_id)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/core/posts.php
+++ b/includes/core/posts.php
@@ -1575 +1575 @@
+// FIX: use an allowlist; validate_file($context) and restrict to a known base dir
 $context .= 'Important: Do not include the product price in the metadata. ';
```

### 🟢 OPEN_REDIRECT — `includes/pages/help.php:458` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/pages/help.php
+++ b/includes/pages/help.php
@@ -458 +458 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $result['redirect_url'], home_url() ) )
 wp_redirect( $result['redirect_url'] );
```

## Cross-verified false positives

### ⚫ XSS — `includes/ajax/display/metadata-editor.php:275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ajax/display/metadata-editor.php
+++ b/includes/ajax/display/metadata-editor.php
@@ -275 +275 @@
+		// FIX: esc_html( $ai4seo_read_page_content_via_js )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input type='hidden' id='ai4seo-read-page-content-via-js' value='" . esc_attr( $ai4seo_read_page_content_via_js ) . "' />";
```

---

```
======================================
Round Summary

Target:          ai-for-seo
Version:         2.4.1
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      ? @file_get_contents( $local_path, false, $context )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
