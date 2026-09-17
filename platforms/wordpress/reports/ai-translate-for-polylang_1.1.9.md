# Vulnerability Scan Report — `ai-translate-for-polylang` v1.1.9

- Generated: 2026-09-17 12:34:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ac1f0c7a41d20732b43c236581158c60785e4f2c3a2458a34137674de1182469`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `inc/settingslib.php:202` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settingslib.php
+++ b/inc/settingslib.php
@@ -202 +202 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option($key, sanitize_textarea_field($value));
```

### 🟠 OPTIONS_WRITE — `inc/settingslib.php:204` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settingslib.php
+++ b/inc/settingslib.php
@@ -204 +204 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option($key, sanitize_text_field($value));
```

---

```
======================================
Round Summary

Target:          ai-translate-for-polylang
Version:         1.1.9
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option($key, sanitize_textarea_field($value));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
