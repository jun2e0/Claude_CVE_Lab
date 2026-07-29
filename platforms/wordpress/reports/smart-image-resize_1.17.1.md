# Vulnerability Scan Report — `smart-image-resize` v1.17.1

- Generated: 2026-07-29 04:34:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe8f8841102697265dc7b51dd344b617d593e92533fffc1944fc3470daa0d548`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 SQLI — `src/Admin.php:460` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Admin.php
+++ b/src/Admin.php
@@ -460 +460 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
             $ids = $wpdb->get_col(
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `plugpix-smart-image-resize.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugpix-smart-image-resize.php
+++ b/plugpix-smart-image-resize.php
@@ -55 +55 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
         wp_redirect($_SERVER['REQUEST_URI']);
```

---

```
======================================
Round Summary

Target:          smart-image-resize
Version:         1.17.1
Finding:         sqli via wpdb->get_col
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $ids = $wpdb->get_col(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
