# Vulnerability Scan Report — `simple-sitemap` v3.8.0

- Generated: 2026-09-15 22:50:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b7ef7566c5b8a1b50cf154683eba5e892d8522e6e8abe98f7a24a8172c14720`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ LFI — `shared/class-editor-preview-controller.php:158` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/shared/class-editor-preview-controller.php
+++ b/shared/class-editor-preview-controller.php
@@ -158 +158 @@
+				// FIX: use an allowlist; validate_file($attributes['include']) and restrict to a known base dir
 				'include'    => Shortcode_Utility::parse_id_list( $attributes['include'] ),
```

### ⚪ LFI — `shared/class-editor-preview-controller.php:210` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/shared/class-editor-preview-controller.php
+++ b/shared/class-editor-preview-controller.php
@@ -210 +210 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = Shortcode_Utility::parse_id_list( $attributes['include_menu_ids'] );
```

### 🔶 FILE_UPLOAD — `lib/classes/plugin-admin-pages/class-settings-new-features.php:123` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in render_sub_menu_form (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-sitemap
Version:         3.8.0
Finding:         lfi via include/require
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      'include'    => Shortcode_Utility::parse_id_list( $attributes['include'] ),
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
