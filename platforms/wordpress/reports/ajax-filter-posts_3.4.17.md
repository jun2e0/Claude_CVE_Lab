# Vulnerability Scan Report — `ajax-filter-posts` v3.4.17

- Generated: 2026-07-17 13:44:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e3ba0ae0186532bfd60e04bc941142eecbc7c155a8487063de9a0dbac77dcb36`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `inc/Shortcode.php:746` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Shortcode.php
+++ b/inc/Shortcode.php
@@ -746 +746 @@
+					// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo do_shortcode( $shortcode ); ?>
```

---

```
======================================
Round Summary

Target:          ajax-filter-posts
Version:         3.4.17
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <?php echo do_shortcode( $shortcode ); ?>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
