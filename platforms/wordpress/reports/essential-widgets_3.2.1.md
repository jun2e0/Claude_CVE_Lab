# Vulnerability Scan Report — `essential-widgets` v3.2.1

- Generated: 2026-08-03 06:46:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8d7a1b27d0748f7a0b55848e800e77e1fc135510adc276b2510750d1c226f7d4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `admin/class-essential-widgets-admin.php:179` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-essential-widgets-admin.php
+++ b/admin/class-essential-widgets-admin.php
@@ -179 +179 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( update_option( 'essential_widgets_options', $option_value ) ) {
```

---

```
======================================
Round Summary

Target:          essential-widgets
Version:         3.2.1
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ( update_option( 'essential_widgets_options', $option_value ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
