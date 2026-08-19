# Vulnerability Scan Report — `revisionize` v2.3.4

- Generated: 2026-08-19 06:14:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6e36bb1177f8a06baa9cd75021bf057d6af09db7d2771b7ba41e6d8db66501c3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `settings.php:309` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -309 +309 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = file_get_contents($filename);
```

### 🔵 OPTIONS_WRITE — `settings.php:102` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -102 +102 @@
-    update_site_option('revisionize_network_settings', $_POST['revisionize_network_settings']);  
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+    update_site_option('revisionize_network_settings', $_POST['revisionize_network_settings']);
```

---

```
======================================
Round Summary

Target:          revisionize
Version:         2.3.4
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $data = file_get_contents($filename);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
