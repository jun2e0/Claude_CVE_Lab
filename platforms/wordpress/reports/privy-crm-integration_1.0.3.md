# Vulnerability Scan Report — `privy-crm-integration` v1.0.3

- Generated: 2026-08-18 00:26:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `464fa7faa30390a21e12b00697f8775b150cbf82c452e32bf59e630415e56324`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/class-privyr-crm-options.php:29` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $fields)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-privyr-crm-options.php
+++ b/includes/class-privyr-crm-options.php
@@ -29 +29 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(Privyr_Constants::WP_OPTION_NAME, $filtered_values);
```

---

```
======================================
Round Summary

Target:          privy-crm-integration
Version:         1.0.3
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option(Privyr_Constants::WP_OPTION_NAME, $filtered_values);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
