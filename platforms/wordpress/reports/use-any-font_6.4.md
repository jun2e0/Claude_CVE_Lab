# Vulnerability Scan Report — `use-any-font` v6.4

- Generated: 2026-07-29 07:20:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5d7be8a915e6169c93dae2059bb798e55d3bf604d1c992fc52efc184a0fe477e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/views/uaf_main.php:33` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/uaf_main.php
+++ b/includes/views/uaf_main.php
@@ -33 +33 @@
+// FIX: use an allowlist; validate_file($uaf_tabs[$currentTab]) and restrict to a known base dir
 <?php include($uaf_tabs[$currentTab]['path']); ?>
```

### 🟢 PATH_TRAVERSAL — `includes/functions/uaf_font_functions.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $convertResponse/$font_name/$predefined_font_id)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/functions/uaf_font_functions.php
+++ b/includes/functions/uaf_font_functions.php
@@ -53 +53 @@
+// FIX: sanitize_file_name( basename( $fh ) ) + base-dir containment check
 fwrite($fh, $fontFileContent);
```

## Cross-verified false positives

### ⚫ SSRF — `includes/functions/uaf_admin_functions.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions/uaf_admin_functions.php
+++ b/includes/functions/uaf_admin_functions.php
@@ -56 +56 @@
+// FIX: wp_http_validate_url( $api_key_return ) + host allowlist before the request
 $api_key_return = wp_remote_get($GLOBALS['uaf_user_settings']['uaf_server_url'].'/uaf_convertor/validate_key.php?license_key='.$uaf_api_key.'&url='.$uaf_site_url, array('timeout'=>60,'sslverify'=>false,'user-agent'=>get_bloginfo( 'url' )));
```

---

```
======================================
Round Summary

Target:          use-any-font
Version:         6.4
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      <?php include($uaf_tabs[$currentTab]['path']); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
