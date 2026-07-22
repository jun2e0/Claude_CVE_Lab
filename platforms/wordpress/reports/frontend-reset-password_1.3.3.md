# Vulnerability Scan Report — `frontend-reset-password` v1.3.3

- Generated: 2026-07-22 10:18:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eda00916bcfd9ba657f6b5caa85338f3f4b1d7abba4611c0af1cae734627c846`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 5 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/somfrp-functions.php:473` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/somfrp-functions.php
+++ b/includes/somfrp-functions.php
@@ -473 +473 @@
+// FIX: esc_html( $user_login )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php printf( esc_html__( 'Username: %s', 'frontend-reset-password' ), $user_login ); ?></p>
```

### 🟢 LFI — `includes/settings/common/rest-endpoints/class-error-logs-endpoint.php:128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
+++ b/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
@@ -128 +128 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = file_get_contents( $full_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 LFI — `includes/settings/common/rest-endpoints/class-error-logs-endpoint.php:230` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
+++ b/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
@@ -230 +230 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents( $full_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 PATH_TRAVERSAL — `includes/settings/common/rest-endpoints/class-error-logs-endpoint.php:231` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
+++ b/includes/settings/common/rest-endpoints/class-error-logs-endpoint.php
@@ -231 +231 @@
+// FIX: sanitize_file_name( basename( $full_path ) ) + base-dir containment check
 file_put_contents( $full_path, $new_entry . "\n\n" . $file_content ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
```

### 🟢 SSRF — `includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php:101` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php
+++ b/includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php
@@ -101 +101 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_get($request_uri);
```

### 🟢 SSRF — `includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php:196` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $license_key/$plugin_id)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php
+++ b/includes/settings/organization/divi-engine/rest-endpoints/class-license-rest-endpoint.php
@@ -196 +196 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_get($request_uri);
```

---

```
======================================
Round Summary

Target:          frontend-reset-password
Version:         1.3.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <p><?php printf( esc_html__( 'Username: %s', 'frontend-reset-password' ), $user_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
