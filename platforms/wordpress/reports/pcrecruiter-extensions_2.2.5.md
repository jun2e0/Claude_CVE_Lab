# Vulnerability Scan Report — `pcrecruiter-extensions` v2.2.5

- Generated: 2026-09-18 02:13:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3fef246cafe981b25c5a47d7d7840fad450bfe9930a0ce17bd609f9bbcae5603`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `PCRecruiter-Extensions.php:2565` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/PCRecruiter-Extensions.php
+++ b/PCRecruiter-Extensions.php
@@ -2565 +2565 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('pcrecruiter_job_default_og_image', esc_url_raw( wp_unslash( $_POST['pcrecruiter_job_default_og_image'] ) ));
```

### 🟠 XSS — `includes/class-seo-enhancements.php:1461` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-seo-enhancements.php
+++ b/includes/class-seo-enhancements.php
@@ -1461 +1461 @@
+// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- raw binary image data
```

### 🟡 SQLI — `includes/class-job-manager.php:1641` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-job-manager.php
+++ b/includes/class-job-manager.php
@@ -1641 +1641 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results($sql);
```

### 🟢 PATH_TRAVERSAL — `PCRecruiter-Extensions.php:532` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $record)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/PCRecruiter-Extensions.php
+++ b/PCRecruiter-Extensions.php
@@ -532 +532 @@
+// FIX: sanitize_file_name( basename( $record ) ) + base-dir containment check
 @file_put_contents(pcrecruiter_sync_log_file(), wp_json_encode($record) . "\n", FILE_APPEND | LOCK_EX);
```

### 🟢 SSRF — `includes/class-seo-enhancements.php:1425` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-seo-enhancements.php
+++ b/includes/class-seo-enhancements.php
@@ -1425 +1425 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, array(
```

### 🟢 HEADER_INJECTION — `includes/class-seo-enhancements.php:1458` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-seo-enhancements.php
+++ b/includes/class-seo-enhancements.php
@@ -1458 +1458 @@
+// FIX: strip CR/LF and sanitize before header( $content_type )
 header('Content-Type: ' . $content_type);
```

### 🔶 SSRF — `includes/class-seo-enhancements.php:1425` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in proxy_logo_image, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `PCRecruiter-Extensions.php:348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/PCRecruiter-Extensions.php
+++ b/PCRecruiter-Extensions.php
@@ -348 +348 @@
+        // FIX: use an allowlist; validate_file($rawData) and restrict to a known base dir
         $rawData = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          pcrecruiter-extensions
Version:         2.2.5
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      update_option('pcrecruiter_job_default_og_image', esc_url_raw( wp_unslash( $_POS
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
