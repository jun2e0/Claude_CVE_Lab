# Vulnerability Scan Report — `press-this` v2.0.2

- Generated: 2026-07-26 11:18:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `baea7b961ce2dce7bbc4e161ab0189b1e0dd8fc7cf66145c2b271a9b3c14cdb1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ SSRF — `press-this-plugin.php:1217` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/press-this-plugin.php
+++ b/press-this-plugin.php
@@ -1217 +1217 @@
+	// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 	$response = wp_remote_get( $url, $args );
```

## Cross-verified false positives

### ⚫ XSS — `class-wp-press-this-plugin.php:1641` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-wp-press-this-plugin.php
+++ b/class-wp-press-this-plugin.php
@@ -1641 +1641 @@
+// FIX: esc_html( $press_this_data )   /* or esc_attr / wp_kses_post depending on context */
 window.pressThisData = <?php echo wp_json_encode( $press_this_data ); ?>;
```

---

```
======================================
Round Summary

Target:          press-this
Version:         2.0.2
Finding:         ssrf via wp_remote
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_get( $url, $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
