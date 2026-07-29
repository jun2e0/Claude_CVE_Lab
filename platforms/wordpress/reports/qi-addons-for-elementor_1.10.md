# Vulnerability Scan Report — `qi-addons-for-elementor` v1.10

- Generated: 2026-07-29 08:14:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9c7578946c871e64003bfc7acec6224e2fc0e1ee14ee5d40ed649fdbae79a003`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/admin/inc/admin-notice/class-qiaddonsforelementor-admin-notice.php:265` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/inc/admin-notice/class-qiaddonsforelementor-admin-notice.php
+++ b/inc/admin/inc/admin-notice/class-qiaddonsforelementor-admin-notice.php
@@ -265 +265 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/inc/admin-notice/class-qiaddonsforelementor-admin-notice.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qi_addons_for_elementor_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          qi-addons-for-elementor
Version:         1.10
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
