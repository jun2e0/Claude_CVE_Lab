# Vulnerability Scan Report — `subscriptions-for-woocommerce` v2.0.0

- Generated: 2026-07-22 09:48:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `72035a2a40fae467711968e21a984a690f95124bcb9bf1d118d310bd0778bce1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/class-subscriptions-for-woocommerce-admin.php:1395` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-subscriptions-for-woocommerce-admin.php
+++ b/admin/class-subscriptions-for-woocommerce-admin.php
@@ -1395 +1395 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 LFI — `admin/partials/wps-membership-manage.php:162` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wps-membership-manage.php
+++ b/admin/partials/wps-membership-manage.php
@@ -162 +162 @@
+// FIX: use an allowlist; validate_file($wps_partial_file) and restrict to a known base dir
 require_once $wps_partial_file;
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-subscriptions-for-woocommerce-onboarding-steps.php:154` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wps_sfw_send_onboarding_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wps_sfw_send_onboarding_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wps_sfw_onboarding_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-subscriptions-for-woocommerce-onboarding-steps.php:158` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sfw_skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wps_sfw_skip_onboarding_popup() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-subscriptions-for-woocommerce-onboarding-steps.php:153` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wps_sfw_send_onboarding_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wps_sfw_send_onboarding_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-subscriptions-for-woocommerce-onboarding-steps.php:157` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sfw_skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wps_sfw_skip_onboarding_popup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/class-subscriptions-for-woocommerce-admin-subscription-list.php:528` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-subscriptions-for-woocommerce-admin-subscription-list.php
+++ b/admin/partials/class-subscriptions-for-woocommerce-admin-subscription-list.php
@@ -528 +528 @@
+	// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="page" value="<?php echo esc_attr( $_GET['page'] ); ?>">
```

### ⚫ XSS — `admin/partials/class-subscriptions-for-woocommerce-admin-subscription-list.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-subscriptions-for-woocommerce-admin-subscription-list.php
+++ b/admin/partials/class-subscriptions-for-woocommerce-admin-subscription-list.php
@@ -529 +529 @@
+	// FIX: esc_html( $_GET['sfw_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="sfw_tab" value="<?php echo isset( $_GET['sfw_tab'] ) ? esc_attr( $_GET['sfw_tab'] ) : ''; ?>">
```

---

```
======================================
Round Summary

Target:          subscriptions-for-woocommerce
Version:         2.0.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
