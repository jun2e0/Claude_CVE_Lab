# Vulnerability Scan Report — `wallet-system-for-woocommerce` v2.7.8

- Generated: 2026-07-28 08:27:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bdcdaab8b51b26262fdf4e34d8d88569960dc63303597ac8c4ab07cd60db113f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `public/partials/wallet-system-for-woocommerce-public-display.php:294` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/wallet-system-for-woocommerce-public-display.php
+++ b/public/partials/wallet-system-for-woocommerce-public-display.php
@@ -294 +294 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload = wp_handle_upload( $file, array( 'test_form' => false ) );
```

### 🟡 FILE_UPLOAD — `public/partials/wallet-system-for-woocommerce-shortcode.php:367` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/wallet-system-for-woocommerce-shortcode.php
+++ b/public/partials/wallet-system-for-woocommerce-shortcode.php
@@ -367 +367 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload = wp_handle_upload( $file, array( 'test_form' => false ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wallet-system-for-woocommerce-onboarding-steps.php:126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wps_wsfw_send_onboarding_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wps_wsfw_send_onboarding_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wps_wsfw_onboarding_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wallet-system-for-woocommerce-onboarding-steps.php:130` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wsfw_skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wps_wsfw_skip_onboarding_popup() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wallet-system-for-woocommerce-onboarding-steps.php:125` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wps_wsfw_send_onboarding_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wps_wsfw_send_onboarding_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wallet-system-for-woocommerce-onboarding-steps.php:129` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wsfw_skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wps_wsfw_skip_onboarding_popup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/partials/class-wallet-user-table.php:661` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-wallet-user-table.php
+++ b/admin/partials/class-wallet-user-table.php
@@ -661 +661 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://api.twilio.com/2010-04-01/Accounts/' . $account_sid . '/Messages.json', $request_args );
```

---

```
======================================
Round Summary

Target:          wallet-system-for-woocommerce
Version:         2.7.8
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      $upload = wp_handle_upload( $file, array( 'test_form' => false ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
