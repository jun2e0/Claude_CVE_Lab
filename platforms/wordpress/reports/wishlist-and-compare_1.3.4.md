# Vulnerability Scan Report — `wishlist-and-compare` v1.3.4

- Generated: 2026-07-17 16:52:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e45d7dcb4d990e926b5abc2e0ee2220d81aa41fa61a789200ff426459f534a5`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/base/class-thwwc-settings-links.php:500` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/base/class-thwwc-settings-links.php
+++ b/inc/base/class-thwwc-settings-links.php
@@ -500 +500 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://feedback.themehigh.in/api/add_feedbacks', array(
```

---

```
======================================
Round Summary

Target:          wishlist-and-compare
Version:         1.3.4
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post('https://feedback.themehigh.in/api/add_feedbacks', ar
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
