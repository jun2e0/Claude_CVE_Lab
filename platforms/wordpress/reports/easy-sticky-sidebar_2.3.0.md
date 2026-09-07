# Vulnerability Scan Report — `easy-sticky-sidebar` v2.3.0

- Generated: 2026-09-07 12:35:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9314a8a6a97632dccaa42ce7fb5284361d79366d1082d97f86e5bc58b0504244`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `inc/ClassAdminOptions.php:205` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ClassAdminOptions.php
+++ b/inc/ClassAdminOptions.php
@@ -205 +205 @@
+// FIX: json_decode($saved_template) OR unserialize($saved_template, ['allowed_classes' => false])
 $saved_template = maybe_unserialize($saved_template);
```

### 🔵 LFI — `inc/import-export.php:80` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/import-export.php
+++ b/inc/import-export.php
@@ -80 +80 @@
+		// FIX: use an allowlist; validate_file($sidebars) and restrict to a known base dir
 		$sidebars = @file_get_contents($_FILES['cta-import']['tmp_name']);
```

### ⚪ SQLI — `inc/import-export.php:205` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/import-export.php
+++ b/inc/import-export.php
@@ -205 +205 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $sidebars )   /* never interpolate raw */
 		$sidebars = $wpdb->get_results("SELECT * FROM $wpdb->sticky_cta");
```

### 🔶 FILE_UPLOAD — `inc/import-export.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in import_sidebars (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          easy-sticky-sidebar
Version:         2.3.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $saved_template = maybe_unserialize($saved_template);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
