# Vulnerability Scan Report — `advanced-coupons-for-woocommerce-free` v4.7.4

- Generated: 2026-07-24 06:45:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5099bc9faf5048a5ea9e78479df21c2b70a0ddaad699cf7f2ad09bf4bfb7012b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `Models/REST_API/API_Coupon_Templates.php:205` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/Models/REST_API/API_Coupon_Templates.php
+++ b/Models/REST_API/API_Coupon_Templates.php
@@ -205 +205 @@
+        // FIX: wp_http_validate_url( $data ) + host allowlist before the request
         $data = wp_remote_get( $this->_get_coupon_templates_server_base() . $path );
```

### ⚪ SSRF — `Models/REST_API/API_Coupon_Templates.php:468` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Models/REST_API/API_Coupon_Templates.php
+++ b/Models/REST_API/API_Coupon_Templates.php
@@ -468 +468 @@
+        // FIX: wp_http_validate_url( $data ) + host allowlist before the request
         $data = wp_remote_get( $this->_get_coupon_templates_server_base() . $path . 'templates/' . $id . '.json' );
```

### ⚪ OPEN_REDIRECT — `Models/URL_Coupons.php:265` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Models/URL_Coupons.php
+++ b/Models/URL_Coupons.php
@@ -265 +265 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
         wp_redirect( $redirect_url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
```

### ⚪ OPEN_REDIRECT — `Models/URL_Coupons.php:294` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Models/URL_Coupons.php
+++ b/Models/URL_Coupons.php
@@ -294 +294 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
         wp_redirect( $redirect_url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
```

## Cross-verified false positives

### ⚫ LFI — `Helpers/Traits/Block.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Helpers/Traits/Block.php
+++ b/Helpers/Traits/Block.php
@@ -79 +79 @@
+        // FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
         $raw_input    = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          advanced-coupons-for-woocommerce-free
Version:         4.7.4
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $data = wp_remote_get( $this->_get_coupon_templates_server_base() . $path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
