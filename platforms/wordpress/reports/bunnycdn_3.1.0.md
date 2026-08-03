# Vulnerability Scan Report — `bunnycdn` v3.1.0

- Generated: 2026-08-03 04:21:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e9d0615ab96355b45b320a804d90cfb0081d9de0d4335d3131c8e257d4b3b431`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `src/Admin/Controller/Index.php:64` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Admin/Controller/Index.php
+++ b/src/Admin/Controller/Index.php
@@ -64 +64 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('bunnycdn_api_key', $token);
```

### 🟢 OPTIONS_WRITE — `src/Admin/Controller/UserData.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Admin/Controller/UserData.php
+++ b/src/Admin/Controller/UserData.php
@@ -51 +51 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('bunnycdn_api_user', $user);
```

### ⚪ OPTIONS_WRITE — `src/Admin/Controller/Cdn.php:195` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Controller/Cdn.php
+++ b/src/Admin/Controller/Cdn.php
@@ -195 +195 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('bunnycdn_api_key', $apiKey);
```

---

```
======================================
Round Summary

Target:          bunnycdn
Version:         3.1.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option('bunnycdn_api_key', $token);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
