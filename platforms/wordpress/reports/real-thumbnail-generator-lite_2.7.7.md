# Vulnerability Scan Report — `real-thumbnail-generator-lite` v2.7.7

- Generated: 2026-10-03 08:10:28Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dac8ef0c40efd54f7531afb5f849552701da0d30e1fd62e876ab534f47bc7938`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `inc/rest/Service.php:82` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/rest/Service.php
+++ b/inc/rest/Service.php
@@ -82 +82 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option(RTG_OPT_PREFIX . '_thumbnail_folder', $thumbnailFolder);
```

### 🟠 OPTIONS_WRITE — `inc/rest/Service.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/rest/Service.php
+++ b/inc/rest/Service.php
@@ -83 +83 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option(RTG_OPT_PREFIX . '_thumbnail_filename', $thumbnailFilename);
```

### 🟠 OPTIONS_WRITE — `inc/rest/Service.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/rest/Service.php
+++ b/inc/rest/Service.php
@@ -84 +84 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option(RTG_OPT_PREFIX . '_chunk_size', $chunkSize);
```

---

```
======================================
Round Summary

Target:          real-thumbnail-generator-lite
Version:         2.7.7
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      \update_option(RTG_OPT_PREFIX . '_thumbnail_folder', $thumbnailFolder);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
