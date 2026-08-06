# Vulnerability Scan Report — `lws-optimize` v4.1.2

- Generated: 2026-08-06 05:12:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c4069b709dc0b190a9adc74f1d5eb130db4d4ead91c24f79d87f490e75d8717a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔶 axis_review | 18 |
| 🟣 authz_review | 29 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 29 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `Classes/FileCache/LwsOptimizeCloudFlare.php:198` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Classes/FileCache/LwsOptimizeCloudFlare.php
+++ b/Classes/FileCache/LwsOptimizeCloudFlare.php
@@ -198 +198 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 SSRF — `Classes/FileCache/LwsOptimizeCloudFlare.php:236` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Classes/FileCache/LwsOptimizeCloudFlare.php
+++ b/Classes/FileCache/LwsOptimizeCloudFlare.php
@@ -236 +236 @@
+// FIX: wp_http_validate_url( $zones_response ) + host allowlist before the request
 $zones_response = wp_remote_get(
```

### 🟡 SSRF — `Classes/FileCache/LwsOptimizeCloudFlare.php:367` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Classes/FileCache/LwsOptimizeCloudFlare.php
+++ b/Classes/FileCache/LwsOptimizeCloudFlare.php
@@ -367 +367 @@
+// FIX: wp_http_validate_url( $set_ttl_cache ) + host allowlist before the request
 $set_ttl_cache = wp_remote_request(
```

### 🟡 XSS — `Classes/FileCache/lwsop_cache_serve.php:162` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Classes/FileCache/lwsop_cache_serve.php
+++ b/Classes/FileCache/lwsop_cache_serve.php
@@ -162 +162 @@
+// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 echo $body;
```

### 🟢 PATH_TRAVERSAL — `Classes/Front/LwsOptimizeCriticalCSS.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/Classes/Front/LwsOptimizeCriticalCSS.php
+++ b/Classes/Front/LwsOptimizeCriticalCSS.php
@@ -106 +106 @@
+// FIX: sanitize_file_name( basename( $critical_file ) ) + base-dir containment check
 file_put_contents($critical_file, wp_remote_retrieve_body($critical_content));
```

### 🟢 PATH_TRAVERSAL — `Classes/Front/LwsOptimizeCriticalCSS.php:111` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/Classes/Front/LwsOptimizeCriticalCSS.php
+++ b/Classes/Front/LwsOptimizeCriticalCSS.php
@@ -111 +111 @@
+// FIX: sanitize_file_name( basename( $critical_file ) ) + base-dir containment check
 file_put_contents($critical_file, $result['criticalCss']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_manage_state`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax lws_optimize_manage_state() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:121` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_checkboxes_action_delayed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_manage_config_delayed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:122` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_exclusions_changes_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_manage_exclusions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_exclusions_media_changes_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_manage_exclusions_media() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwsop_start_preload_fb`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lwsop_preload_fb() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwsop_change_preload_amount`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lwsop_change_preload_amount() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:140` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwsop_save_excluded_url`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lwsop_save_urls_fb() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:141` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwsop_save_excluded_cookies`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lwsop_save_cookies_fb() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:145` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_set_url_to_preload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lwsop_set_url_preload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:149` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_set_url_to_preload_font`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lwsop_set_url_preload_font() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:157` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwsop_check_preload_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lwsop_check_preload_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:159` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_clear_fb_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_clear_cache() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:160` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_op_clear_all_caches`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_op_clear_all_caches() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:162` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_clear_html_fb_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_clear_htmlcache() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:163` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_clear_style_fb_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_clear_stylecache() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:164` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_clear_currentpage_fb_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_clear_currentcache() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:167` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_fb_cache_change_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_set_fb_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:168` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_fb_cache_change_cache_time`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_set_fb_timer() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:169` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_change_preload_source`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_set_preload_source() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:178` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwsop_deactivate_temporarily`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lwsop_deactivate_temporarily() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:179` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_do_pagespeed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lwsop_do_pagespeed_test() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:185` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_set_maintenance_db_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_set_maintenance_db_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:186` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_get_maintenance_db_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax lws_optimize_manage_maintenance_get() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/FileCache/LwsOptimizeCloudFlare.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_complete_cloudflare_integration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax lws_optimize_complete_cloudflare_integration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/FileCache/LwsOptimizeCloudFlare.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_cloudflare_deactivation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax lws_optimize_cloudflare_deactivation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Images/LwsOptimizeImageOptimizationPro.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_image_conversion_data_fetch`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax lws_optimize_refresh_conversion_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Images/LwsOptimizeImageOptimizationPro.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_start_conversion_standard`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax lws_optimize_start_conversion_standard() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Images/LwsOptimizeImageOptimizationPro.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_start_autoconversion_api`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax lws_optimize_start_autoconversion_api() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Images/LwsOptimizeImageOptimizationPro.php:72` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_optimize_start_autoconversion_standard`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax lws_optimize_start_autoconversion_standard() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `Classes/LwsOptimize.php:1183` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in lws_optimize_set_cache_htaccess (reach=ADMIN,AJAX-AUTH) - denies ? | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php,php5

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `Classes/Admin/LwsOptimizeManageAdmin.php:934` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in lws_optimize_manage_config_delayed (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `Classes/Admin/LwsOptimizeManageAdmin.php:1958` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in lws_optimize_clear_currentcache (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `Classes/FileCache/lwsop_cache_serve.php:198` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in lwsop_serve_track_hit (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `Classes/FileCache/LwsOptimizeUsageStats.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in track (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `Classes/Front/LwsOptimizeCriticalCSS.php:60` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in getCriticalCSS (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `Classes/LwsOptimize.php:523` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in lwsop_dump_all_dynamic_caches (reach=ADMIN,AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `Classes/LwsOptimize.php:837` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in lws_optimize_start_filebased_preload (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `Classes/Front/LwsOptimizeCriticalCSSManager.php:214` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `Classes/Front/LwsOptimizeCriticalCSSManager.php:226` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `Classes/Images/LwsOptimizeImageOptimizationPro.php:1332` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wp_attached_file, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `Classes/Images/LwsOptimizeImageOptimizationPro.php:1753` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=lws_optimize_image_api_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `Classes/Images/LwsOptimizeImageOptimizationPro.php:1775` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=lws_optimize_image_api_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `Classes/Images/LwsOptimizeImageOptimizationPro.php:2076` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=lws_optimize_image_api_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Classes/RUM/LwsOptimizeRUM.php:360` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler collect is [NO-GUARD | HIGH] with guard=wp_ajax_lwsop_rum_collect,wp_ajax_nopriv_lwsop_rum_collect and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:1907` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler lws_optimize_clear_cache is [PUBLIC | HIGH] with guard=clear_fb_caching and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:1931` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler lws_optimize_clear_stylecache is [PUBLIC | HIGH] with guard=clear_style_fb_caching and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Classes/Admin/LwsOptimizeManageAdmin.php:1944` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler lws_optimize_clear_htmlcache is [PUBLIC | HIGH] with guard=clear_html_fb_caching and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `Classes/RUM/LwsOptimizeRUM.php:373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Classes/RUM/LwsOptimizeRUM.php
+++ b/Classes/RUM/LwsOptimizeRUM.php
@@ -373 +373 @@
+        // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
         $raw  = file_get_contents('php://input');
```

### ⚫ SSRF — `Classes/Admin/LwsOptimizeManageAdmin.php:2226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Classes/Admin/LwsOptimizeManageAdmin.php
+++ b/Classes/Admin/LwsOptimizeManageAdmin.php
@@ -2226 +2226 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($endpoint, ['timeout' => 45, 'sslverify' => true]);
```

### ⚫ XSS — `Classes/Admin/LwsOptimizeManageAdmin.php:536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Classes/Admin/LwsOptimizeManageAdmin.php
+++ b/Classes/Admin/LwsOptimizeManageAdmin.php
@@ -536 +536 @@
+                            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                             request_uri: '<?php echo isset($_SERVER['REQUEST_URI']) ? esc_url(wp_unslash($_SERVER['REQUEST_URI'])) : ''; ?>'
```

---

```
======================================
Round Summary

Target:          lws-optimize
Version:         4.1.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      53  FalsePositives(x-verified): 3
Root Cause:      $response = wp_remote_get(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
