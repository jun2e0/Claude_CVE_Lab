# Vulnerability Scan Report — `legalblink-for-aruba` v1.1.7

- Generated: 2026-09-13 09:37:57Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7241aa41c7d0bcbb0ebdd9996f898d039511b9a35b633b0e649a29aca349abc5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `classes/helper/class-lbfa-option-helper.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key/$value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/classes/helper/class-lbfa-option-helper.php
+++ b/classes/helper/class-lbfa-option-helper.php
@@ -42 +42 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_site_option(self::OPTION_PREFIX . $key, $value);
```

---

```
======================================
Round Summary

Target:          legalblink-for-aruba
Version:         1.1.7
Finding:         options_write via update_site_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return update_site_option(self::OPTION_PREFIX . $key, $value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
