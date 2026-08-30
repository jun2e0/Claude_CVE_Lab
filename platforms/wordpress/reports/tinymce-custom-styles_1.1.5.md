# Vulnerability Scan Report — `tinymce-custom-styles` v1.1.5

- Generated: 2026-08-30 02:44:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ff6436dce03eefba6ff7aad84611a374db71aec6ece52325952a9a03aaa08459`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### ⚪ OPTIONS_WRITE — `tinymce-custom-styles.php:360` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tinymce-custom-styles.php
+++ b/tinymce-custom-styles.php
@@ -360 +360 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ($_POST["tcs_locstyle"] != get_option('tcs_locstyle')) update_option("tcs_locstyle", sanitize_text_field($_POST['tcs_locstyle']));
```

### ⚪ OPTIONS_WRITE — `tinymce-custom-styles.php:361` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tinymce-custom-styles.php
+++ b/tinymce-custom-styles.php
@@ -361 +361 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ($_POST["tcs_cuslink"]  != get_option('tcs_cuslink'))  update_option("tcs_cuslink",  sanitize_text_field($_POST['tcs_cuslink']));
```

### ⚪ OPTIONS_WRITE — `tinymce-custom-styles.php:363` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tinymce-custom-styles.php
+++ b/tinymce-custom-styles.php
@@ -363 +363 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ($valUseSubMenu != get_option('tcs_submenu'))  update_option("tcs_submenu",  $valUseSubMenu);
```

### ⚪ OPTIONS_WRITE — `tinymce-custom-styles.php:365` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tinymce-custom-styles.php
+++ b/tinymce-custom-styles.php
@@ -365 +365 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ($valNoMerge != get_option('tcs_nomerge'))  update_option("tcs_nomerge",  $valNoMerge);
```

---

```
======================================
Round Summary

Target:          tinymce-custom-styles
Version:         1.1.5
Finding:         options_write via update_option
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      if ($_POST["tcs_locstyle"] != get_option('tcs_locstyle')) update_option("tcs_loc
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
