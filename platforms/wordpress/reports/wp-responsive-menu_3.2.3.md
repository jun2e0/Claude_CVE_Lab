# Vulnerability Scan Report — `wp-responsive-menu` v3.2.3

- Generated: 2026-08-03 03:56:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ed943a84700ab71b4971a902158e91f51d17c7bae787e54f25d1c9dbac8b7cf1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/class-wp-responsive-menu.php:361` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-wp-responsive-menu.php
+++ b/inc/class-wp-responsive-menu.php
@@ -361 +361 @@
+// FIX: wp_http_validate_url( $content ) + host allowlist before the request
 $content = wp_remote_get($remoteLink);
```

---

```
======================================
Round Summary

Target:          wp-responsive-menu
Version:         3.2.3
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $content = wp_remote_get($remoteLink);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
