# Vulnerability Scan Report — `noindex-seo` v3.1.3

- Generated: 2026-09-07 12:37:00Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e619e12717bc3ecb40daa85b2f2fdbb2d628fe8f846435e7bd095efa7ba899c5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `noindex-seo.php:1974` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/noindex-seo.php
+++ b/noindex-seo.php
@@ -1974 +1974 @@
+		// FIX: esc_html( $override )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="noindex-seo-directives-container" style="<?php echo $override ? '' : 'display: none;'; ?>">
```

### 🔵 XSS — `noindex-seo.php:2245` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/noindex-seo.php
+++ b/noindex-seo.php
@@ -2245 +2245 @@
+			// FIX: esc_html( $override )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="noindex-seo-term-directives" style="margin-top: 8px; <?php echo $override ? '' : 'display:none;'; ?>">
```

## Cross-verified false positives

### ⚫ XSS — `noindex-seo.php:2397` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/noindex-seo.php
+++ b/noindex-seo.php
@@ -2397 +2397 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		echo 'data-' . esc_attr( $key ) . '="' . esc_attr( (string) $value ) . '" ';
```

---

```
======================================
Round Summary

Target:          noindex-seo
Version:         3.1.3
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      <div id="noindex-seo-directives-container" style="<?php echo $override ? '' : 'd
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
