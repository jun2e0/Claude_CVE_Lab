# Vulnerability Scan Report — `video-embed-privacy` v1.3

- Generated: 2026-08-04 04:52:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3d24f9e9e666ea515248578da4fadf71e8f3a2c41886c276d976a5dda5406698`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `preview/preview.php:19` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/preview/preview.php
+++ b/preview/preview.php
@@ -19 +19 @@
+// FIX: use an allowlist; validate_file($c) and restrict to a known base dir
 $c = file_get_contents($url);
```

### 🟡 XSS — `preview/preview.php:23` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/preview/preview.php
+++ b/preview/preview.php
@@ -23 +23 @@
+// FIX: esc_html( $c )   /* or esc_attr / wp_kses_post depending on context */
 echo $c;
```

### ⚪ XSS — `preview/preview.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/preview/preview.php
+++ b/preview/preview.php
@@ -13 +13 @@
+// FIX: esc_html( $v )   /* or esc_attr / wp_kses_post depending on context */
 preg_match("/^[\w-]+$/", $v) or die("invalid v");
```

### ⚪ PATH_TRAVERSAL — `preview/preview.php:21` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/preview/preview.php
+++ b/preview/preview.php
@@ -21 +21 @@
+	// FIX: sanitize_file_name( basename( $v ) ) + base-dir containment check
 	@file_put_contents(dirname(__FILE__) . "/$v.jpg", $c);
```

---

```
======================================
Round Summary

Target:          video-embed-privacy
Version:         1.3
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $c = file_get_contents($url);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
