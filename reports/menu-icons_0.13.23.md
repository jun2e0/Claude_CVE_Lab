# Vulnerability Scan Report — `menu-icons` v0.13.23

- Generated: 2026-07-17 08:42:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b0344a9cbe183091c7230cc97377176365de9730fda2b884b3709601cbfc5480`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `includes/settings.php:238` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -238 +238 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 			wp_redirect( $redirect_url );
```

---

```
======================================
Round Summary

Target:          menu-icons
Version:         0.13.23
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $redirect_url );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
