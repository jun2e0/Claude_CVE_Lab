# Vulnerability Scan Report — `universal-honey-pot` v6.0.0

- Generated: 2026-08-03 06:24:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d1a6c6bcdbefdcc0a33f62c68f1260f77f411e907a2f1311c0b596bb7af3ed8e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `admin/class-settings.php:109` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-settings.php
+++ b/admin/class-settings.php
@@ -109 +109 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'universal_honey_pot_use_user_behaviour', $new_option );
```

---

```
======================================
Round Summary

Target:          universal-honey-pot
Version:         6.0.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'universal_honey_pot_use_user_behaviour', $new_option );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
