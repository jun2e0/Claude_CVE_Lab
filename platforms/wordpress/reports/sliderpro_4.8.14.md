# Vulnerability Scan Report — `sliderpro` v4.8.14

- Generated: 2026-08-20 07:28:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `730f8881cfc58267be5172bb229037002222cd770d564f2362309ffaabf90070`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 7 |
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/class-sliderpro-add-ons.php:318` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-sliderpro-add-ons.php
+++ b/admin/class-sliderpro-add-ons.php
@@ -318 +318 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(
```

### 🟡 XSS — `admin/class-sliderpro-admin.php:652` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-sliderpro-admin.php
+++ b/admin/class-sliderpro-admin.php
@@ -652 +652 @@
+// FIX: esc_html( $slider_output )   /* or esc_attr / wp_kses_post depending on context */
 echo $slider_output;
```

### 🟡 XSS — `admin/class-sliderpro-admin.php:1101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-sliderpro-admin.php
+++ b/admin/class-sliderpro-admin.php
@@ -1101 +1101 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->load_content_type_settings( $type, $slide_default_settings, $slide_settings );
```

### 🔵 OPTIONS_WRITE — `admin/class-sliderpro-admin.php:370` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-sliderpro-admin.php
+++ b/admin/class-sliderpro-admin.php
@@ -370 +370 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'sliderpro_load_stylesheets', $load_stylesheets );
```

### 🔵 OPTIONS_WRITE — `admin/class-sliderpro-admin.php:425` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-sliderpro-admin.php
+++ b/admin/class-sliderpro-admin.php
@@ -425 +425 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'sliderpro_access', $access );
```

### ⚪ XSS — `admin/views/slider/slider.php:2` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/slider/slider.php
+++ b/admin/views/slider/slider.php
@@ -2 +2 @@
+	// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 	<h2><?php echo isset( $_GET['action'] ) && $_GET['action'] === 'edit' ? __( 'Edit Slider', 'sliderpro' ) : __( 'Add New Slider', 'sliderpro' ); ?></h2>
```

### ⚪ XSS — `admin/views/slider/slider.php:54` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/slider/slider.php
+++ b/admin/views/slider/slider.php
@@ -54 +54 @@
+						// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="submit" name="submit" class="button-primary" value="<?php echo isset( $_GET['action'] ) && $_GET['action'] === 'edit' ? __( 'Update', 'sliderpro' ) : __( 'Create', 'sliderpro' ); ?>" />
```

### 🟣 BROKEN_ACCESS_CONTROL — `public/class-lightbox-slider.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sliderpro_load_lightbox_slider`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_load_lightbox_slider() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/views/sliders/sliders.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sliders reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/sliders/sliders.php:48` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sliderpro_custom_css)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/sliders/sliders.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sliderpro_custom_js)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/slider/slider.php:2` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/slider/slider.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-sliderpro-admin.php:712` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_get_breakpoints_preset is [NO-GUARD | HIGH] with guard=wp_ajax_sliderpro_get_breakpoints_preset and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-sliderpro-admin.php:1270` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_add_breakpoint_setting is [NO-GUARD | HIGH] with guard=wp_ajax_sliderpro_add_breakpoint_setting and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sliderpro
Version:         4.8.14
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      15  FalsePositives(x-verified): 0
Root Cause:      $request = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
