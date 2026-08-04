# Vulnerability Scan Report — `delete-me` v3.2

- Generated: 2026-08-04 00:53:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `88c50890a7113f5c340aacc93b10a69e2aa55deeac004c74fb4216a6b4b07d0e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `inc/delete_user.php:144` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/delete_user.php
+++ b/inc/delete_user.php
@@ -144 +144 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 is_admin() ? wp_redirect( ( $this->option['settings']['your_profile_landing_url'] == '' ) ? $same_url : $this->option['settings']['your_profile_landing_url'] ) : wp_redirect( ( $shortcode_landing_url == '' ) ? $same_url : $shortcode_landing_url );
```

---

```
======================================
Round Summary

Target:          delete-me
Version:         3.2
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      is_admin() ? wp_redirect( ( $this->option['settings']['your_profile_landing_url'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
