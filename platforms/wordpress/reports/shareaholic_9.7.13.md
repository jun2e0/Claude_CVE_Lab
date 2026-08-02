# Vulnerability Scan Report — `shareaholic` v9.7.13

- Generated: 2026-08-02 12:30:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `97960efc1647253080c82739a47ea8b5239257e05065a3a7f24f5e3b5935e7b7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `curl.php:100` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/curl.php
+++ b/curl.php
@@ -100 +100 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response                         = wp_remote_post( $url, $request );
```

### 🟢 XSS — `utilities.php:27` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $thing)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/utilities.php
+++ b/utilities.php
@@ -27 +27 @@
+// FIX: esc_html( $thing )   /* or esc_attr / wp_kses_post depending on context */
 error_log( print_r( $thing, true ) );
```

### 🟢 OPTIONS_WRITE — `utilities.php:244` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $array)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/utilities.php
+++ b/utilities.php
@@ -244 +244 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'shareaholic_settings', $new_settings );
```

---

```
======================================
Round Summary

Target:          shareaholic
Version:         9.7.13
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $response                         = wp_remote_post( $url, $request );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
