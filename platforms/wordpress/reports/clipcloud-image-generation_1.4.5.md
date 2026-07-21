# Vulnerability Scan Report — `clipcloud-image-generation` v1.4.5

- Generated: 2026-07-18 03:55:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f0ea1beb6c3584cebc7c9d36b736b67ccccf37e2f59152083c62182b8eddc00`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `clipcloud-image-generation.php:8109` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/clipcloud-image-generation.php
+++ b/clipcloud-image-generation.php
@@ -8109 +8109 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_request(
```

### 🟡 SSRF — `clipcloud-image-generation.php:8153` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/clipcloud-image-generation.php
+++ b/clipcloud-image-generation.php
@@ -8153 +8153 @@
+// FIX: wp_http_validate_url( $bal_res ) + host allowlist before the request
 $bal_res = wp_remote_request(
```

---

```
======================================
Round Summary

Target:          clipcloud-image-generation
Version:         1.4.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $res = wp_remote_request(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
