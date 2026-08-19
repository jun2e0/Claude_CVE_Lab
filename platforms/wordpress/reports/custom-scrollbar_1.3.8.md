# Vulnerability Scan Report — `custom-scrollbar` v1.3.8

- Generated: 2026-08-19 01:05:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `63335d289ac6dd2aef058cc750f192529ed2f5bdcfa3f86bf198a9a10483779a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `include/library/apf/factory/_common/form/field_type/AdminPageFramework_FieldType_system.php:140` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/include/library/apf/factory/_common/form/field_type/AdminPageFramework_FieldType_system.php
+++ b/include/library/apf/factory/_common/form/field_type/AdminPageFramework_FieldType_system.php
@@ -140 +140 @@
+        // FIX: wp_http_validate_url( $_vResponse ) + host allowlist before the request
         $_vResponse = false === $_vResponse ? wp_remote_post(add_query_arg($_GET, admin_url($GLOBALS['pagenow'])), array('sslverify' => false, 'timeout' => 60, 'body' => array('apf_remote_request_test' => '_testing', 'cmd' => '_notify-validate'),)) : $_vResponse;
```

### 🟠 SSRF — `include/library/apf/factory/_common/form/field_type/AdminPageFramework_FieldType_system.php:146` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/include/library/apf/factory/_common/form/field_type/AdminPageFramework_FieldType_system.php
+++ b/include/library/apf/factory/_common/form/field_type/AdminPageFramework_FieldType_system.php
@@ -146 +146 @@
+        // FIX: wp_http_validate_url( $_aoResponse ) + host allowlist before the request
         $_aoResponse = false === $_aoResponse ? wp_remote_get(add_query_arg($_GET + array('apf_remote_request_test' => '_testing'), admin_url($GLOBALS['pagenow'])), array('sslverify' => false, 'timeout' => 60,)) : $_aoResponse;
```

### 🟢 OPTIONS_WRITE — `include/library/apf/factory/admin_page/_model/delegate/validaor/AdminPageFramework_Model__FormSubmission__Validator__Export.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/include/library/apf/factory/admin_page/_model/delegate/validaor/AdminPageFramework_Model__FormSubmission__Validator__Export.php
+++ b/include/library/apf/factory/admin_page/_model/delegate/validaor/AdminPageFramework_Model__FormSubmission__Validator__Export.php
@@ -52 +52 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($_sImportOptionKey, $_mData);
```

---

```
======================================
Round Summary

Target:          custom-scrollbar
Version:         1.3.8
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $_vResponse = false === $_vResponse ? wp_remote_post(add_query_arg($_GET, admin_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
