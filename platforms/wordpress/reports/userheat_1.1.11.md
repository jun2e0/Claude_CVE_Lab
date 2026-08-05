# Vulnerability Scan Report — `userheat` v1.1.11

- Generated: 2026-08-05 04:41:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dcdd9317a3b6fccd2c948d161431a539446bea4920ecd69dadf7b96170892dcc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `userheat.php:113` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/userheat.php
+++ b/userheat.php
@@ -113 +113 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option('uh_groupid', $_POST['groupid']);
```

---

```
======================================
Round Summary

Target:          userheat
Version:         1.1.11
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option('uh_groupid', $_POST['groupid']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
