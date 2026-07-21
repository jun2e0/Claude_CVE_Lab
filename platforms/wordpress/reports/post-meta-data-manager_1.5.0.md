# Vulnerability Scan Report — `post-meta-data-manager` v1.5.0

- Generated: 2026-07-17 11:44:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7c6b06c1c867dd93f1756ff6b93a11e6ea3c5597e833c9b63fb1e33f51205797`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `includes/admin/class-pmdm-wp-admin.php:635` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pmdm-wp-admin.php
+++ b/includes/admin/class-pmdm-wp-admin.php
@@ -635 +635 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
 					wp_redirect($_SERVER["HTTP_REFERER"]);
```

---

```
======================================
Round Summary

Target:          post-meta-data-manager
Version:         1.5.0
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect($_SERVER["HTTP_REFERER"]);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
