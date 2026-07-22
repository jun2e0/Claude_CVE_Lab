# Vulnerability Scan Report — `image-optimization` v1.7.6

- Generated: 2026-07-22 11:46:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0375595878ec280a075d33dda55c9f6f8b69c5efa73ec8f92722d77b3b280ace`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `modules/core/components/pointers.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:image_optimizer_pointer_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_pointers() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `modules/oauth/components/connect.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/oauth/components/connect.php
+++ b/modules/oauth/components/connect.php
@@ -87 +87 @@
+// FIX: wp_http_validate_url( $token_response ) + host allowlist before the request
 $token_response = wp_remote_request( self::API_URL . '/get_token', [
```

---

```
======================================
Round Summary

Target:          image-optimization
Version:         1.7.6
Finding:         broken_access_control via authed-ajax:image_optimizer_pointer_dismissed
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_image_optimizer_pointer_dismissed -> dismiss_pointers()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
