# Vulnerability Scan Report — `sticky-header-effects-for-elementor` v2.2.0

- Generated: 2026-07-29 09:46:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c7e19c8064f2915da5c5eee955ef687bcbf7cba0b629b3c8fcae6e37c8260793`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/dashboard/class-she-dashboard-ajax.php:648` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/dashboard/class-she-dashboard-ajax.php
+++ b/includes/dashboard/class-she-dashboard-ajax.php
@@ -648 +648 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $api_url, $args );
```

### 🟡 SSRF — `includes/dashboard/class-she-dashboard-ajax.php:652` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/dashboard/class-she-dashboard-ajax.php
+++ b/includes/dashboard/class-she-dashboard-ajax.php
@@ -652 +652 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $api_url, $args );
```

### 🟡 SSRF — `includes/notices/class-she-deactivate-feedback.php:305` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/notices/class-she-deactivate-feedback.php
+++ b/includes/notices/class-she-deactivate-feedback.php
@@ -305 +305 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_post(
```

---

```
======================================
Round Summary

Target:          sticky-header-effects-for-elementor
Version:         2.2.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post( $api_url, $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
