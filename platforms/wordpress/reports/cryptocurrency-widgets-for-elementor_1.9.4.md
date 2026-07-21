# Vulnerability Scan Report — `cryptocurrency-widgets-for-elementor` v1.9.4

- Generated: 2026-07-17 05:08:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fc912ad00cf60f6200d9305fa70625fcce9aa95dd25b98e385f423b1b5ea9b23`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/feedback/admin-feedback-form.php:222` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/feedback/admin-feedback-form.php
+++ b/admin/feedback/admin-feedback-form.php
@@ -222 +222 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response          = wp_remote_post(
```

### 🟣 BROKEN_ACCESS_CONTROL — `cryptocurrency-widgets-for-elementor.php:89` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ccew_getData`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'ccew_getData' -> ccew_getData() (handler not resolved in-file; review authorization)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cryptocurrency-widgets-for-elementor
Version:         1.9.4
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response          = wp_remote_post(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
