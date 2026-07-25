# Vulnerability Scan Report — `easy-facebook-likebox` v6.7.8

- Generated: 2026-07-25 14:03:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7e41a08ebb560e9b518392603ba37b85bff1d2e8f56709eec755eb78296f6c2f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 8 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `twitter/includes/api/class-esf-twitter-api-accounts.php:179` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/twitter/includes/api/class-esf-twitter-api-accounts.php
+++ b/twitter/includes/api/class-esf-twitter-api-accounts.php
@@ -179 +179 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results(
```

### 🟡 SQLI — `youtube/includes/api/class-esf-youtube-api-accounts.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/youtube/includes/api/class-esf-youtube-api-accounts.php
+++ b/youtube/includes/api/class-esf-youtube-api-accounts.php
@@ -174 +174 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-esf-admin.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:esf_change_module_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax esf_change_module_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-esf-admin.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:esf_remove_access_token`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax esf_remove_access_token() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-esf-admin.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:esf_save_general_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax esf_save_general_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-esf-admin.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:esf_save_gdpr_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax esf_save_gdpr_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-esf-admin.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:esf_save_translation_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax esf_save_translation_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `instagram/admin/class-easy-facebook-likebox-instagram-admin.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mif_remove_access_token`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax esf_insta_remove_access_token() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `instagram/admin/class-easy-facebook-likebox-instagram-admin.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mif_save_access_token`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax esf_insta_save_access_token() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `facebook/admin/class-easy-facebook-likebox-admin.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:efbl_save_fb_access_token`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax efbl_save_facebook_access_token() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `facebook/admin/class-easy-facebook-likebox-admin.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/facebook/admin/class-easy-facebook-likebox-admin.php
+++ b/facebook/admin/class-easy-facebook-likebox-admin.php
@@ -232 +232 @@
+// FIX: wp_http_validate_url( $fta_pages ) + host allowlist before the request
 $fta_pages = wp_remote_get( $fta_api_url, $args );
```

### ⚫ SSRF — `facebook/admin/class-easy-facebook-likebox-admin.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/facebook/admin/class-easy-facebook-likebox-admin.php
+++ b/facebook/admin/class-easy-facebook-likebox-admin.php
@@ -250 +250 @@
+// FIX: wp_http_validate_url( $auth_img_src ) + host allowlist before the request
 $auth_img_src = wp_remote_get( $auth_img_src, $args );
```

### ⚫ SSRF — `instagram/admin/class-easy-facebook-likebox-instagram-admin.php:296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
+++ b/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
@@ -296 +296 @@
+// FIX: wp_http_validate_url( $pages_api_response ) + host allowlist before the request
 $pages_api_response = wp_remote_get( $pages_api_url, $http_args );
```

### ⚫ SSRF — `instagram/admin/class-easy-facebook-likebox-instagram-admin.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
+++ b/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
@@ -330 +330 @@
+// FIX: wp_http_validate_url( $instagram_accounts_api_response ) + host allowlist before the request
 $instagram_accounts_api_response = wp_remote_get( $instagram_accounts_api_url, $http_args );
```

### ⚫ SSRF — `instagram/admin/class-easy-facebook-likebox-instagram-admin.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
+++ b/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
@@ -343 +343 @@
+// FIX: wp_http_validate_url( $instagram_account_api_result ) + host allowlist before the request
 $instagram_account_api_result = wp_remote_get( $instagram_account_api_url, $http_args );
```

### ⚫ SSRF — `instagram/admin/class-easy-facebook-likebox-instagram-admin.php:369` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
+++ b/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
@@ -369 +369 @@
+// FIX: wp_http_validate_url( $auth_img_src_response ) + host allowlist before the request
 $auth_img_src_response = wp_remote_get( $auth_img_src_url, $http_args );
```

### ⚫ SSRF — `instagram/admin/class-easy-facebook-likebox-instagram-admin.php:430` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
+++ b/instagram/admin/class-easy-facebook-likebox-instagram-admin.php
@@ -430 +430 @@
+// FIX: wp_http_validate_url( $author_api_response ) + host allowlist before the request
 $author_api_response = wp_remote_get( $author_api_url, $http_args );
```

---

```
======================================
Round Summary

Target:          easy-facebook-likebox
Version:         6.7.8
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 7
Root Cause:      $rows = $wpdb->get_results(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
