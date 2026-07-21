# Vulnerability Scan Report — `ghl-wizard` v2.2.8

- Generated: 2026-07-17 13:43:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a857445415ebfc9586f79de907d4199c21cfdb45c1157fe7c629edf4c920b519`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/membership-page.php:120` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/membership-page.php
+++ b/inc/membership-page.php
@@ -120 +120 @@
+// FIX: esc_html( $delete_url )   /* or esc_attr / wp_kses_post depending on context */
 <td> <a href="<?php echo $delete_url; ?>"> delete </td>
```

### ⚪ LFI — `inc/wp_user.php:422` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/wp_user.php
+++ b/inc/wp_user.php
@@ -422 +422 @@
+			// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 			$data         = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          ghl-wizard
Version:         2.2.8
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <td> <a href="<?php echo $delete_url; ?>"> delete </td>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
