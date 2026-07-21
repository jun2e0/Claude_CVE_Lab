# Vulnerability Scan Report — `squeeze` v1.7.11

- Generated: 2026-07-20 14:44:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c3d48870d605cf178f7f20def4c1005a7f1d7af48868e47857ad8db4dadf4561`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `inc/handlers.php:598` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/handlers.php
+++ b/inc/handlers.php
@@ -598 +598 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile( $file_path );
```

### 🟡 SSRF — `inc/handlers.php:619` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/handlers.php
+++ b/inc/handlers.php
@@ -619 +619 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $provider_url, array(
```

---

```
======================================
Round Summary

Target:          squeeze
Version:         1.7.11
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      readfile( $file_path );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
