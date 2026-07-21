# Vulnerability Scan Report — `cloudsecure-wp-security` v1.4.10

- Generated: 2026-07-17 08:45:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6a6c9bcdfa963a17b8d046a94b1f55a6ee266187bb6615d0d3021b90e318885b`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ LFI — `modules/waf-engine.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/waf-engine.php
+++ b/modules/waf-engine.php
@@ -41 +41 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body     = file_get_contents( 'php://input' );
```

### ⚪ LFI — `modules/waf-engine.php:77` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/waf-engine.php
+++ b/modules/waf-engine.php
@@ -77 +77 @@
+			// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 			$post_data = file_get_contents( 'php://input' );
```

## Cross-verified false positives

### ⚫ XSS — `modules/two-factor-authentication.php:267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/two-factor-authentication.php
+++ b/modules/two-factor-authentication.php
@@ -267 +267 @@
+						// FIX: esc_html( $_REQUEST['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo esc_attr( wp_validate_redirect( wp_unslash( $_REQUEST['redirect_to'] ?? '' ), admin_url() ) ); ?>"/>
```

---

```
======================================
Round Summary

Target:          cloudsecure-wp-security
Version:         1.4.10
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $request_body     = file_get_contents( 'php://input' );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
