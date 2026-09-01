# Vulnerability Scan Report — `aitasi-coming-soon` v2.0.2

- Generated: 2026-09-01 10:03:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c0d59a3688cf30c09454f1fd4403e31f43d13fcfc085465463b9d1f5106828ce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 15 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/codestar-framework/classes/shortcode.class.php:117` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/admin/codestar-framework/classes/shortcode.class.php
+++ b/admin/codestar-framework/classes/shortcode.class.php
@@ -117 +117 @@
+    // FIX: esc_html( $_REQUEST['shortcode'] )   /* or esc_attr / wp_kses_post depending on context */
     if( ! isset( $_REQUEST['shortcode'] ) ) { die(); }
```

### 🟡 XSS — `admin/codestar-framework/classes/shortcode.class.php:135` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/codestar-framework/classes/shortcode.class.php
+++ b/admin/codestar-framework/classes/shortcode.class.php
@@ -135 +135 @@
+// FIX: esc_html( $field )   /* or esc_attr / wp_kses_post depending on context */
 echo cs_add_element( $field, $field_default, 'shortcode' );
```

### 🟢 XSS — `admin/codestar-framework/classes/shortcode.class.php:145` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/codestar-framework/classes/shortcode.class.php
+++ b/admin/codestar-framework/classes/shortcode.class.php
@@ -145 +145 @@
+// FIX: esc_html( $clone_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="cs-shortcode-clone" data-clone-id="'. $clone_id .'">';
```

### 🟢 XSS — `admin/codestar-framework/classes/shortcode.class.php:164` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/codestar-framework/classes/shortcode.class.php
+++ b/admin/codestar-framework/classes/shortcode.class.php
@@ -164 +164 @@
+// FIX: esc_html( $shortcode['clone_title'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="cs-clone-button"><a id="shortcode-clone-button" class="button" href="#"><i class="fa fa-plus-circle"></i> '. $shortcode['clone_title'] .'</a></div>';
```

### ⚪ OPTIONS_WRITE — `aitasi.php:105` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/aitasi.php
+++ b/aitasi.php
@@ -105 +105 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'aitasi_subscriber_list', $_POST['aitasi_subscriber_list'] );
```

### ⚪ HEADER_INJECTION — `aitasi.php:106` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/aitasi.php
+++ b/aitasi.php
@@ -106 +106 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER['REQUEST_URI'] )
 			header( 'Location: ' . $_SERVER['REQUEST_URI'] );
```

### 🔶 XSS — `template/comingsoon.php:7` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_site_title)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/comingsoon.php:8` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_keyword_content)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/comingsoon.php:9` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_description_content)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/comingsoon.php:83` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_home_image_background_attachment)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/comingsoon.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_home_image_background_ol)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/inc/stylization_css.php:10` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_home_content_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/inc/stylization_css.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_main_brand_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/inc/stylization_css.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_main_brand_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/inc/stylization_css.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_main_brand_hover_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/inc/stylization_css.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_main_brand_hover_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/inc/stylization_css.php:61` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_main_brand_hover_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/section-home.php:13` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_logo_width)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/section-home.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_logo_height)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `template/section-home.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=aitasi_main_titles)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/codestar-framework/functions/helpers.php:84` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=base, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `aitasi.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/aitasi.php
+++ b/aitasi.php
@@ -106 +106 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			header( 'Location: ' . $_SERVER['REQUEST_URI'] );
```

---

```
======================================
Round Summary

Target:          aitasi-coming-soon
Version:         2.0.2
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 1
Root Cause:      if( ! isset( $_REQUEST['shortcode'] ) ) { die(); }
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
