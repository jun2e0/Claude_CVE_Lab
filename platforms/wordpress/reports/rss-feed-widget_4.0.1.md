# Vulnerability Scan Report — `rss-feed-widget` v4.0.1

- Generated: 2026-12-09 10:42:55Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1776767c591fb0f98079e9cc2c5a74d29b6f1a1d32b231a2c34246f290a4ff57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-rfw-admin.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rfw-admin.php
+++ b/includes/class-rfw-admin.php
@@ -148 +148 @@
+			// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 			printf( '<a href="%s" class="nav-tab%s">%s</a>', esc_url( $url ), $slug === $active ? ' nav-tab-active' : '', esc_html( $label ) );
```

---

```
======================================
Round Summary

Target:          rss-feed-widget
Version:         4.0.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
