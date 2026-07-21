# Vulnerability Scan Report — `mobile-login-woocommerce` v2.7.2

- Generated: 2026-07-17 13:37:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b18f302d2afd3ca68b62565fb90247fc84ae3cef0308ed3648c8ef0faa93f244`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/class-xoo-ml-admin-settings.php:95` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-xoo-ml-admin-settings.php
+++ b/admin/class-xoo-ml-admin-settings.php
@@ -95 +95 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $register_url, array(
```

### 🟡 SSRF — `admin/class-xoo-ml-admin-settings.php:138` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-xoo-ml-admin-settings.php
+++ b/admin/class-xoo-ml-admin-settings.php
@@ -138 +138 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $fetch_numbers_url, array(
```

### 🟡 SSRF — `includes/class-xoo-ml-verification.php:460` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-xoo-ml-verification.php
+++ b/includes/class-xoo-ml-verification.php
@@ -460 +460 @@
+// FIX: wp_http_validate_url( $validate_raw ) + host allowlist before the request
 $validate_raw 	= wp_remote_post( "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=".xoo_ml_helper()->get_service_option('fb-api-key'), $args );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-xoo-ml-verification.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:xoo_ml_request_otp`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler request_otp() reads/renders post content or meta with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mobile-login-woocommerce
Version:         2.7.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post( $register_url, array(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
