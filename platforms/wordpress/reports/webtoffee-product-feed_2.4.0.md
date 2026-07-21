# Vulnerability Scan Report — `webtoffee-product-feed` v2.4.0

- Generated: 2026-07-19 07:46:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `15b2fc52badb570fd2fa65927f89c93d54fc6f0309bff12465866a074aff8b03`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `admin/modules/history/history.php:275` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/modules/history/history.php
+++ b/admin/modules/history/history.php
@@ -275 +275 @@
+		// FIX: use an allowlist; validate_file($url_params_allowed) and restrict to a known base dir
 		$url_params_allowed=array(); //this array will only include the allowed $_GET params. This will use in pagination section
```

### 🟡 LFI — `admin/modules/cron/cron.php:1320` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/cron/cron.php
+++ b/admin/modules/cron/cron.php
@@ -1320 +1320 @@
+// FIX: use an allowlist; validate_file($action_type) and restrict to a known base dir
 include_once dirname(plugin_dir_path(__FILE__))."/{$action_type}/views/_{$action_type}_advanced_page.php";
```

### 🟡 XSS — `admin/modules/export/export.php:1078` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/export/export.php
+++ b/admin/modules/export/export.php
@@ -1078 +1078 @@
+// FIX: esc_html( $file_content )   /* or esc_attr / wp_kses_post depending on context */
 echo $file_content;//phpcs:ignore
```

### 🟡 XSS — `admin/modules/export/export.php:1087` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/export/export.php
+++ b/admin/modules/export/export.php
@@ -1087 +1087 @@
+// FIX: esc_html( $handle )   /* or esc_attr / wp_kses_post depending on context */
 echo fread($handle, 8192); //phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/banner/class-wbte-ema-banner.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_ema_banner_analytics_page_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wbte_ema_banner_analytics_page_dismiss_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/banner/class-wt-bfcm-twenty-twenty-five.php:92` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_hide_promotion_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_smart_coupon_promotion_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/class-webtoffee-product-feed-sync-admin.php:1143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-webtoffee-product-feed-sync-admin.php
+++ b/admin/class-webtoffee-product-feed-sync-admin.php
@@ -1143 +1143 @@
+// FIX: wp_http_validate_url( $batch_response ) + host allowlist before the request
 $batch_response			 = wp_remote_post( $items_batch, $request_body );
```

### ⚫ SSRF — `includes/class-wt-productfeed-uninstall-feedback.php:275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wt-productfeed-uninstall-feedback.php
+++ b/includes/class-wt-productfeed-uninstall-feedback.php
@@ -275 +275 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post('https://feedback.webtoffee.com/wp-json/productfeed/v1/uninstall', array(
```

### ⚫ XSS — `admin/views/admin-settings-custom-fields.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin-settings-custom-fields.php
+++ b/admin/views/admin-settings-custom-fields.php
@@ -131 +131 @@
-    <form method="post" action="<?php echo esc_url(sanitize_text_field(wp_unslash($_SERVER["REQUEST_URI"] ?? ''))); ?>" id="wt_pf_settings_custom_fields_form" class="wt_pf_settings_custom_fields_form">			
+    // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
+    <form method="post" action="<?php echo esc_url(sanitize_text_field(wp_unslash($_SERVER["REQUEST_URI"] ?? ''))); ?>" id="wt_pf_settings_custom_fields_form" class="wt_pf_settings_custom_fields_form">
```

---

```
======================================
Round Summary

Target:          webtoffee-product-feed
Version:         2.4.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 3
Root Cause:      $url_params_allowed=array(); //this array will only include the allowed $_GET pa
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
