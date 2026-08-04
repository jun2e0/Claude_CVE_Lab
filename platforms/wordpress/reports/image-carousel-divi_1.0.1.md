# Vulnerability Scan Report — `image-carousel-divi` v1.0.1

- Generated: 2026-08-04 02:04:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cf9c79fb1904cb82f7bfd2f9d395c1b2a88d33e35e735b6aa86dc2a4db28b23c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `lwp-image-carousel.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lwp-image-carousel.php
+++ b/lwp-image-carousel.php
@@ -94 +94 @@
+			// FIX: use an allowlist; validate_file($gallery_ids) and restrict to a known base dir
 			'include'        => $gallery_ids,
```

## Cross-verified false positives

### ⚫ XSS — `lwp-image-carousel.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lwp-image-carousel.php
+++ b/lwp-image-carousel.php
@@ -124 +124 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $result );
```

---

```
======================================
Round Summary

Target:          image-carousel-divi
Version:         1.0.1
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      'include'        => $gallery_ids,
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
