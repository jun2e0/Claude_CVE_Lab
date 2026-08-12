# Vulnerability Scan Report — `what-the-file` v1.6.1

- Generated: 2026-08-12 02:43:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b8b86ad194575bfd5341a0148e9725f30203c4882d4ff101252add548f3647d1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `classes/class-nag.php:40` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-nag.php
+++ b/classes/class-nag.php
@@ -40 +40 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 			wp_redirect( $redirect_url );
```

---

```
======================================
Round Summary

Target:          what-the-file
Version:         1.6.1
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $redirect_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
