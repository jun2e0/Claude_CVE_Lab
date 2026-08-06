# Vulnerability Scan Report — `disable-right-click-for-wp` v1.1.6

- Generated: 2026-08-06 09:05:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ebfc99ade054051c7785d078aacbb2ea924d97e3bd3bc4b6d848ca958bf803d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `functions.php:9` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -9 +9 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         if (esc_html(get_option('amm_drcfw_show_msg')) === sanitize_text_field($_POST['amm_drcfw_show_msg']) || update_option('amm_drcfw_show_msg', sanitize_text_field($_POST['amm_drcfw_show_msg']))) {
```

---

```
======================================
Round Summary

Target:          disable-right-click-for-wp
Version:         1.1.6
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if (esc_html(get_option('amm_drcfw_show_msg')) === sanitize_text_field($_POST['a
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
