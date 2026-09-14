# Vulnerability Scan Report — `tinymce-advanced` v5.10.1

- Generated: 2026-09-14 05:02:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d82aed60e1898756d9b0d5cc74d7ed05d2414d3e733f140c6d0a6ebdf0e74181`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `tinymce-advanced.php:1031` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/tinymce-advanced.php
+++ b/tinymce-advanced.php
@@ -1031 +1031 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'tadv_settings', $settings );
```

### 🟠 LFI — `tinymce-advanced.php:1086` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/tinymce-advanced.php
+++ b/tinymce-advanced.php
@@ -1086 +1086 @@
+		// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 		$settings = @file_get_contents( $_FILES['tadv-import']['tmp_name'] );
```

### 🟢 OPTIONS_WRITE — `tinymce-advanced.php:431` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/tinymce-advanced.php
+++ b/tinymce-advanced.php
@@ -431 +431 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'tadv_admin_settings', $admin_settings );
```

### 🟢 OPTIONS_WRITE — `tinymce-advanced.php:1072` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/tinymce-advanced.php
+++ b/tinymce-advanced.php
@@ -1072 +1072 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'tadv_admin_settings', $save_admin_settings );
```

---

```
======================================
Round Summary

Target:          tinymce-advanced
Version:         5.10.1
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option( 'tadv_settings', $settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
