# Vulnerability Scan Report — `ultimate-post-list` v5.2.9

- Generated: 2026-07-24 18:25:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ec49cec7d1ee38204b3503a3a342604cc17fc1796c2ae7c4077d871bd422d37`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `uninstall.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/uninstall.php
+++ b/uninstall.php
@@ -36 +36 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $status, home_url() ) )
 	wp_redirect( self_admin_url( "plugins.php?plugin_status=$status&paged=$page&s=$s" ) );
```

### ⚫ OPEN_REDIRECT — `uninstall.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/uninstall.php
+++ b/uninstall.php
@@ -42 +42 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $status, home_url() ) )
 	wp_redirect( self_admin_url( "plugins.php?plugin_status=$status&paged=$page&s=$s" ) );
```

---

```
======================================
Round Summary

Target:          ultimate-post-list
Version:         5.2.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
