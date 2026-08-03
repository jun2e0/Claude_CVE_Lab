# Vulnerability Scan Report — `bold-timeline-lite` v1.3.0

- Generated: 2026-08-03 02:40:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e22ff9ebe4ac4d8d84da2182dedc98c39e058f1174f73ce82a38fe749790b8d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `bold-builder-light/bold-builder-light.php:731` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bold-builder-light/bold-builder-light.php
+++ b/bold-builder-light/bold-builder-light.php
@@ -731 +731 @@
+// FIX: wp_http_validate_url( $r ) + host allowlist before the request
 $r = wp_remote_get( $url, array( 'timeout' => 30 ) );
```

### 🟡 SSRF — `bold-builder-light/bold-builder-light.php:768` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bold-builder-light/bold-builder-light.php
+++ b/bold-builder-light/bold-builder-light.php
@@ -768 +768 @@
+// FIX: wp_http_validate_url( $r ) + host allowlist before the request
 $r = wp_remote_get( $url, array( 'timeout' => 30 ) );
```

## Cross-verified false positives

### ⚫ XSS — `bold-builder-light/bold-builder-light.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bold-builder-light/bold-builder-light.php
+++ b/bold-builder-light/bold-builder-light.php
@@ -529 +529 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( isset( $_REQUEST['page'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) : '' ); ?>" />
```

---

```
======================================
Round Summary

Target:          bold-timeline-lite
Version:         1.3.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $r = wp_remote_get( $url, array( 'timeout' => 30 ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
