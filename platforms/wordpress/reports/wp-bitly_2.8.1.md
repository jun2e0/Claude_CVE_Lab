# Vulnerability Scan Report — `wp-bitly` v2.8.1

- Generated: 2026-07-19 08:00:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `11af89ee93c08ace816cf0fec5fd221d420d90959d60a7f6081cee56c5e2dec9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-wp-bitly-auth.php:162` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-bitly-auth.php
+++ b/includes/class-wp-bitly-auth.php
@@ -162 +162 @@
+// FIX: wp_http_validate_url( $http_response ) + host allowlist before the request
 $http_response = wp_remote_post(
```

---

```
======================================
Round Summary

Target:          wp-bitly
Version:         2.8.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $http_response = wp_remote_post(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
