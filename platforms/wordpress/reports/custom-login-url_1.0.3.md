# Vulnerability Scan Report — `custom-login-url` v1.0.3

- Generated: 2026-08-30 12:50:12Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e1d660738d7c03709d524e4760642245e161bb639fc3bfe0f661f8effb19e7f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `functions-admin.php:45` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $input); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions-admin.php
+++ b/functions-admin.php
@@ -45 +45 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option("clu_config", $options);
```

### 🟢 OPEN_REDIRECT — `functions.php:205` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -205 +205 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect($url);
```

---

```
======================================
Round Summary

Target:          custom-login-url
Version:         1.0.3
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option("clu_config", $options);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
