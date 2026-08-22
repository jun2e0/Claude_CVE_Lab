# Vulnerability Scan Report — `builderius` v1.3.6-beta

- Generated: 2026-08-22 09:16:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ad790a218f7a1f8d8b72d2547af831c89b22dfd2528206c4ce722bd02ed517bb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `builderius.php:79` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/builderius.php
+++ b/builderius.php
@@ -79 +79 @@
+    // FIX: strip CR/LF and sanitize before header( $url )
     header(sprintf("Location: %s", $url));
```

### 🟡 XSS — `vendor-prefixed/matthiasmullie/minify/bin/minifycss:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/matthiasmullie/minify/bin/minifycss
+++ b/vendor-prefixed/matthiasmullie/minify/bin/minifycss
@@ -40 +40 @@
+// FIX: esc_html( $minifier )   /* or esc_attr / wp_kses_post depending on context */
 echo $minifier->minify();
```

### 🟡 XSS — `vendor-prefixed/matthiasmullie/minify/bin/minifyjs:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/matthiasmullie/minify/bin/minifyjs
+++ b/vendor-prefixed/matthiasmullie/minify/bin/minifyjs
@@ -40 +40 @@
+// FIX: esc_html( $minifier )   /* or esc_attr / wp_kses_post depending on context */
 echo $minifier->minify();
```

### 🟢 HEADER_INJECTION — `builderius.php:97` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/builderius.php
+++ b/builderius.php
@@ -97 +97 @@
+// FIX: strip CR/LF and sanitize before header( $redirectUrl )
 header(sprintf("Location: %s", $redirectUrl));
```

### 🟢 OPTIONS_WRITE — `src/Bundle/ImportExportBundle/RestApi/Endpoint/WpDataImportSelectionsEndpoint.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Bundle/ImportExportBundle/RestApi/Endpoint/WpDataImportSelectionsEndpoint.php
+++ b/src/Bundle/ImportExportBundle/RestApi/Endpoint/WpDataImportSelectionsEndpoint.php
@@ -292 +292 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('builderius_wp_data_import_selections', $data);
```

## Cross-verified false positives

### ⚫ LFI — `src/Bundle/TemplateBundle/Hook/DynamicDataRequestTemplateChangingHook.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Bundle/TemplateBundle/Hook/DynamicDataRequestTemplateChangingHook.php
+++ b/src/Bundle/TemplateBundle/Hook/DynamicDataRequestTemplateChangingHook.php
@@ -70 +70 @@
+            // FIX: use an allowlist; validate_file($post) and restrict to a known base dir
             $post = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `vendor-prefixed/webonyx/graphql-php/src/Server/Helper.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/webonyx/graphql-php/src/Server/Helper.php
+++ b/vendor-prefixed/webonyx/graphql-php/src/Server/Helper.php
@@ -354 +354 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         return file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          builderius
Version:         1.3.6-beta
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      header(sprintf("Location: %s", $url));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
