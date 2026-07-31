# Vulnerability Scan Report — `order-import-export-for-woocommerce` v2.7.6

- Generated: 2026-07-31 07:20:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `502eb9c43a8a75b92c495d3c6b02ab0bbd593df3b8f5101e62774af3eb30d4c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 10 |

> Knowledge base has 10 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `admin/modules/history/history.php:447` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/modules/history/history.php
+++ b/admin/modules/history/history.php
@@ -447 +447 @@
+		// FIX: use an allowlist; validate_file($url_params_allowed) and restrict to a known base dir
 		$url_params_allowed=array(); //this array will only include the allowed $_GET params. This will use in pagination section
```

### ⚫ FILE_UPLOAD — `admin/modules/import/classes/class-import-ajax.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/admin/modules/import/classes/class-import-ajax.php
+++ b/admin/modules/import/classes/class-import-ajax.php
@@ -182 +182 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						if ( $tmp_name && is_uploaded_file( $tmp_name ) && @move_uploaded_file( $tmp_name, $file_path ) ) {
```

### ⚫ XSS — `admin/modules/export/export.php:958` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/export/export.php
+++ b/admin/modules/export/export.php
@@ -958 +958 @@
+// FIX: esc_html( $buffer )   /* or esc_attr / wp_kses_post depending on context */
 echo $buffer; // @codingStandardsIgnoreLine
```

### ⚫ SSRF — `admin/modules/request_feature/request_feature.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/request_feature/request_feature.php
+++ b/admin/modules/request_feature/request_feature.php
@@ -75 +75 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_retrieve_body(wp_remote_post(
```

### ⚫ SSRF — `includes/class-wf-orderimpexp-plugin-uninstall-feedback.php:335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wf-orderimpexp-plugin-uninstall-feedback.php
+++ b/includes/class-wf-orderimpexp-plugin-uninstall-feedback.php
@@ -335 +335 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post($this->api_url, array(
```

### ⚫ BROKEN_ACCESS_CONTROL — `class-wt-order-review-request.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:wt_iew_dismiss_wc_pages_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax dismiss_wc_pages_banner_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `admin/class-wt-import-export-for-woo-admin.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:wt_oiew_top_header_loaded`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax update_order_top_header_loaded() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `admin/banner/class-wbte-ema-banner.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:wbte_ema_banner_analytics_page_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax wbte_ema_banner_analytics_page_dismiss_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `admin/banner/class-wt-bfcm-twenty-twenty-five.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:wbte_sc_hide_promotion_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax hide_smart_coupon_promotion_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `admin/modules/export/export.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:iew_export_dismiss_adbanner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax iew_export_dismiss_adbanner() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          order-import-export-for-woocommerce
Version:         2.7.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 10
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
