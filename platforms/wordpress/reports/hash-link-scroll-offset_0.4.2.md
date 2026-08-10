# Vulnerability Scan Report — `hash-link-scroll-offset` v0.4.2

- Generated: 2026-08-10 11:29:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `64c1277ed3c3df416557051868d27ab634c222d10845cdda82254acf6464b68a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `hash-link-scroll-offset.php:200` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/hash-link-scroll-offset.php
+++ b/hash-link-scroll-offset.php
@@ -200 +200 @@
+		// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="hash_link_scroll_offset_setting_wrap<?php echo esc_attr( $class ); ?>">
```

---

```
======================================
Round Summary

Target:          hash-link-scroll-offset
Version:         0.4.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
