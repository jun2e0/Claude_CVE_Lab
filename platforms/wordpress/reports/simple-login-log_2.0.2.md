# Vulnerability Scan Report — `simple-login-log` v2.0.2

- Generated: 2026-08-11 00:26:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e31af4ff846e2f332639fc28c53546f93816cc4e60592092fc28b33024fcdd3d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `simple-login-log.php:126` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/simple-login-log.php
+++ b/simple-login-log.php
@@ -126 +126 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( $per_page_option, absint( wp_unslash( $_REQUEST['wp_screen_options']['value'] ) ) );
```

---

```
======================================
Round Summary

Target:          simple-login-log
Version:         2.0.2
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( $per_page_option, absint( wp_unslash( $_REQUEST['wp_screen_option
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
