# Vulnerability Scan Report — `location-weather` v3.0.7

- Generated: 2026-07-25 15:24:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `640ac4317ef028204c5b1cf13126a092a106b4706b430ff5c887cdded148a627`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 13 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `includes/Frontend/Manage_API.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $appid)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/Frontend/Manage_API.php
+++ b/includes/Frontend/Manage_API.php
@@ -120 +120 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );
```

### 🟢 SSRF — `includes/Frontend/Manage_API.php:157` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $appid)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/Frontend/Manage_API.php
+++ b/includes/Frontend/Manage_API.php
@@ -157 +157 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get( $answer );
```

### 🟢 SSRF — `includes/Frontend/Manage_API.php:229` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $appid)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/Frontend/Manage_API.php
+++ b/includes/Frontend/Manage_API.php
@@ -229 +229 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get( $answer );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/Admin_Notices.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:location-weather-never-show-review-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/Admin_Notices.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:location_weather_dismiss_blocks_promo_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_blocks_promo_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/Admin_Notices.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:location_weather_dismiss_blocks_promo_modal`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_blocks_promo_modal() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/ShapedPlugin_Offer_Banner.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:shapedplugin_dismiss_offer_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_offer_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Blocks/Blocks.php:95` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:splw_block_color_settings_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax splw_block_color_settings_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/AdminDashboard/Splw_Blocks_Page_Wrapper.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:splw_update_block_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax splw_update_block_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/AdminDashboard/Splw_Blocks_Page_Wrapper.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:splw_update_integrations_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax splw_update_integrations_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/AdminDashboard/Splw_Blocks_Page_Wrapper.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:splw_get_user_consent`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax splw_get_user_consent() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/AdminDashboard/Splw_Blocks_Page_Wrapper.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:splw_update_setting_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax splw_update_setting_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/AdminDashboard/Splw_Blocks_Page_Wrapper.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwp_clean_weather_transients`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax lwp_clean_weather_transients() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/framework/functions/actions.php:130` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:splwt-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax splwt_import_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/framework/functions/actions.php:157` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:splwt-reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax splwt_reset_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/framework/functions/actions.php:205` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwp_clean_open_weather_transients`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax lwp_clean_open_weather_transients() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/Admin/Location_Weather_Import_Export.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Location_Weather_Import_Export.php
+++ b/includes/Admin/Location_Weather_Import_Export.php
@@ -99 +99 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($export, JSON_PRETTY_PRINT);
```

---

```
======================================
Round Summary

Target:          location-weather
Version:         3.0.7
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      16  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_get( $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
