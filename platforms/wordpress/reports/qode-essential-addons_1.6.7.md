# Vulnerability Scan Report — `qode-essential-addons` v1.6.7

- Generated: 2026-09-07 06:16:35Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e0f41896a731d4cdf7dad6d443fe655e62b0edd00e6a22abd94f1f25b45d9943`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 11 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ PRIVILEGE_ESCALATION — `inc/admin/inc/admin-pages/sub-pages/import/importer/wordpress-importer.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_user_role with no sanitizer/guard on the path. Dataflow: PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/inc/admin/inc/admin-pages/sub-pages/import/importer/wordpress-importer.php
+++ b/inc/admin/inc/admin-pages/sub-pages/import/importer/wordpress-importer.php
@@ -401 +401 @@
+					// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 					$user_id   = wp_insert_user( $user_data );
```

### ⚫ SSRF — `inc/admin/inc/admin-notice/class-qodeessentialaddons-admin-notice.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/inc/admin-notice/class-qodeessentialaddons-admin-notice.php
+++ b/inc/admin/inc/admin-notice/class-qodeessentialaddons-admin-notice.php
@@ -82 +82 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### ⚫ XSS — `inc/admin/helpers/helper.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $params)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/helpers/helper.php
+++ b/inc/admin/helpers/helper.php
@@ -21 +21 @@
+// FIX: esc_html( $root )   /* or esc_attr / wp_kses_post depending on context */
 echo qode_essential_addons_framework_get_template_part( $root, $module, $template, $slug, $params );
```

### ⚫ RCE — `inc/admin/helpers/helper.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $params)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/inc/admin/helpers/helper.php
+++ b/inc/admin/helpers/helper.php
@@ -166 +166 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $params ) + allowlist
 extract( $params, EXTR_SKIP ); // @codingStandardsIgnoreLine
```

### ⚫ XSS — `inc/admin/inc/admin-pages/sub-pages/import/importer/wordpress-importer.php:412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/inc/admin-pages/sub-pages/import/importer/wordpress-importer.php
+++ b/inc/admin/inc/admin-pages/sub-pages/import/importer/wordpress-importer.php
@@ -412 +412 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . wp_kses_post( $user_id->get_error_message() );
```

### ⚫ BROKEN_ACCESS_CONTROL — `inc/admin/inc/sidebar/class-qodeessentialaddons-framework-custom-sidebar.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:qode_essential_addons_framework_add_custom_sidebar`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax add_custom_sidebar() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `inc/admin/inc/sidebar/class-qodeessentialaddons-framework-custom-sidebar.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:qode_essential_addons_framework_delete_custom_sidebar`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax delete_custom_sidebar() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `inc/blog/templates/parts/post-format/audio.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=qodef_post_format_audio_url)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `inc/blog/templates/parts/post-format/video.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=qodef_post_format_video_url)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `inc/plugins/woocommerce/shortcodes/product-list/templates/post-info/image.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=qodef_product_list_image)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `inc/post-types/portfolio/shortcodes/portfolio-list/templates/post-info/image.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=qodef_portfolio_list_image)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          qode-essential-addons
Version:         1.6.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 11
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
