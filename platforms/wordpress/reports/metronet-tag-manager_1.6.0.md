# Vulnerability Scan Report — `metronet-tag-manager` v1.6.0

- Generated: 2026-07-28 11:26:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `befd33fd953d259600757212c6d466926a12bcf0b7d3bd9b037b605306f35c34`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### ⚪ XSS — `metronet-tag-manager.php:532` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/metronet-tag-manager.php
+++ b/metronet-tag-manager.php
@@ -532 +532 @@
+		// FIX: esc_html( $gtm_code )   /* or esc_attr / wp_kses_post depending on context */
 		echo $gtm_code;
```

### ⚪ XSS — `metronet-tag-manager.php:572` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/metronet-tag-manager.php
+++ b/metronet-tag-manager.php
@@ -572 +572 @@
+		// FIX: esc_html( $gtm_code )   /* or esc_attr / wp_kses_post depending on context */
 		echo $gtm_code;
```

## Cross-verified false positives

### ⚫ XSS — `metronet-tag-manager.php:857` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/metronet-tag-manager.php
+++ b/metronet-tag-manager.php
@@ -857 +857 @@
+					// FIX: esc_html( $gtm_code_head )   /* or esc_attr / wp_kses_post depending on context */
 					<p><textarea name="gtm-code-head" class="large-text code" rows="10"><?php echo stripslashes( esc_textarea( $gtm_code_head ) ); ?></textarea></p>
```

### ⚫ XSS — `metronet-tag-manager.php:859` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/metronet-tag-manager.php
+++ b/metronet-tag-manager.php
@@ -859 +859 @@
+					// FIX: esc_html( $gtm_code )   /* or esc_attr / wp_kses_post depending on context */
 					<p><textarea name="gtm-code" class="large-text code" rows="10"><?php echo stripslashes( esc_textarea( $gtm_code ) ); ?></textarea></p>
```

### ⚫ LFI — `metronet-tag-manager.php:976` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/metronet-tag-manager.php
+++ b/metronet-tag-manager.php
@@ -976 +976 @@
+		// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 		$file_content = file_get_contents( sanitize_text_field( $_FILES['mtm_import_file']['tmp_name'] ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions
```

---

```
======================================
Round Summary

Target:          metronet-tag-manager
Version:         1.6.0
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      echo $gtm_code;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
