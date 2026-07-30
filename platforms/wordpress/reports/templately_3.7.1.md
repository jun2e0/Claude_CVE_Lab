# Vulnerability Scan Report — `templately` v3.7.1

- Generated: 2026-07-30 05:29:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f6f6397bc4685fa7b778f88930e310c8a243c3ed9375f35510f109568cf1fcc8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/API/API.php:113` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/API/API.php
+++ b/includes/API/API.php
@@ -113 +113 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitizer ) + allowlist
 				return call_user_func_array( $sanitizer, [ $_value ] );
```

### 🟠 LFI — `includes/API/Items.php:135` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/API/Items.php
+++ b/includes/API/Items.php
@@ -135 +135 @@
+		// FIX: use an allowlist; validate_file($dependencies['include']) and restrict to a known base dir
 		if ( ! empty( $dependencies['include'] ) || ! empty( $dependencies['exclude'] ) ) {
```

### 🟠 SSRF — `includes/Utils/Helper.php:192` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [interprocedural (param $api_url/$body)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/Utils/Helper.php
+++ b/includes/Utils/Helper.php
@@ -192 +192 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, $args);
```

### 🟡 SSRF — `includes/Core/Importer/Runners/DownloadZip.php:79` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Core/Importer/Runners/DownloadZip.php
+++ b/includes/Core/Importer/Runners/DownloadZip.php
@@ -79 +79 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $this->get_api_url( "v2", "import/pack/$id" ), [
```

### 🟢 XSS — `includes/Admin/Settings.php:27` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Settings.php
+++ b/includes/Admin/Settings.php
@@ -27 +27 @@
+// FIX: esc_html( $custom_css )   /* or esc_attr / wp_kses_post depending on context */
 echo "\n<style id='templately-custom-css'>\n".$custom_css."\n</style>\n";
```

### 🟢 LFI — `includes/Core/Importer/Utils/Utils.php:57` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Core/Importer/Utils/Utils.php
+++ b/includes/Core/Importer/Utils/Utils.php
@@ -57 +57 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 return file_get_contents( $file, ...$args );
```

### 🟢 XSS — `includes/Utils/Helper.php:579` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/Utils/Helper.php
+++ b/includes/Utils/Helper.php
@@ -579 +579 @@
+// FIX: esc_html( $log_content )   /* or esc_attr / wp_kses_post depending on context */
 $log_content = print_r($log, true);
```

### ⚪ SQLI — `includes/API/AIContent.php:1628` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/API/AIContent.php
+++ b/includes/API/AIContent.php
@@ -1628 +1628 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $user_id )   /* never interpolate raw */
 		$user_id = $wpdb->get_var($query);
```

### ⚪ PATH_TRAVERSAL — `includes/API/MyClouds.php:226` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/API/MyClouds.php
+++ b/includes/API/MyClouds.php
@@ -226 +226 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			fwrite( $handle, $file_content );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Core/Platform/Gutenberg.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_gutenberg_hide_buttons`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_gutenberg_hide_buttons() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/Core/Importer/FullSiteImport.php:1829` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Core/Importer/FullSiteImport.php
+++ b/includes/Core/Importer/FullSiteImport.php
@@ -1829 +1829 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body     = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/Core/Importer/FullSiteImport.php:1868` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Core/Importer/FullSiteImport.php
+++ b/includes/Core/Importer/FullSiteImport.php
@@ -1868 +1868 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = file_get_contents('php://input');
```

### ⚫ LFI — `includes/Core/Importer/FullSiteImport.php:1932` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Core/Importer/FullSiteImport.php
+++ b/includes/Core/Importer/FullSiteImport.php
@@ -1932 +1932 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          templately
Version:         3.7.1
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 3
Root Cause:      return call_user_func_array( $sanitizer, [ $_value ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
