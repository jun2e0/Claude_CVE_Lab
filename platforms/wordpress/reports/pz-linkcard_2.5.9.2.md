# Vulnerability Scan Report — `pz-linkcard` v2.5.9.2

- Generated: 2026-07-25 14:02:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ff63cdb3fd7de559ad5d208eb74b5dcc3bdfdbf7743bba908d56d4d4c6dc4e7b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `lib/pz-linkcard-settings.php:413` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/pz-linkcard-settings.php
+++ b/lib/pz-linkcard-settings.php
@@ -413 +413 @@
+// FIX: esc_html( $html_notice )   /* or esc_attr / wp_kses_post depending on context */
 echo	$html_notice;
```

### ⚪ LFI — `lib/pz-linkcard-file-import.php:32` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/pz-linkcard-file-import.php
+++ b/lib/pz-linkcard-file-import.php
@@ -32 +32 @@
+	// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 	$handle			=	fopen($temp_path, 'r');
```

---

```
======================================
Round Summary

Target:          pz-linkcard
Version:         2.5.9.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo	$html_notice;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
