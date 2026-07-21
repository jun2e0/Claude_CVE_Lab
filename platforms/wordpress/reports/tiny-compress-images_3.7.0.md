# Vulnerability Scan Report — `tiny-compress-images` v3.7.0

- Generated: 2026-07-17 08:43:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7549fdf69b65dea609fa67857a7a90369e4247db7993ea19196ba8bc8c20f826`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ SSRF — `src/class-tiny-plugin.php:431` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/class-tiny-plugin.php
+++ b/src/class-tiny-plugin.php
@@ -431 +431 @@
+			// FIX: wp_http_validate_url( $args ) + host allowlist before the request
 			wp_remote_post( getenv( 'WORDPRESS_HOST' ) . '/wp-admin/admin-ajax.php', $args );
```

---

```
======================================
Round Summary

Target:          tiny-compress-images
Version:         3.7.0
Finding:         ssrf via wp_remote
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_remote_post( getenv( 'WORDPRESS_HOST' ) . '/wp-admin/admin-ajax.php', $args )
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
