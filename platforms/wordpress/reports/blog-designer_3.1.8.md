# Vulnerability Scan Report — `blog-designer` v3.1.8

- Generated: 2026-08-05 23:08:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `753852e8c8a65fe0515207d041e907aa86cbdb0c949dbf2b4c152bb8a44f74b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 5 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `admin/class-blog-designer-lite-admin.php:134` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-blog-designer-lite-admin.php
+++ b/admin/class-blog-designer-lite-admin.php
@@ -134 +134 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'wp_blog_designer_settings', $settings );
```

### 🟢 XSS — `public/class-blog-designer-lite-public.php:316` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-blog-designer-lite-public.php
+++ b/public/class-blog-designer-lite-public.php
@@ -316 +316 @@
+// FIX: esc_html( $display_slider_controls )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo ( 1 == $display_slider_controls ) ? 'directionNav: true,' : 'directionNav: false,'; ?>
```

### 🔵 DESERIALIZE — `admin/class-blog-designer-lite-admin.php:270` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches maybe_unserialize, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-blog-designer-lite-admin.php
+++ b/admin/class-blog-designer-lite-admin.php
@@ -270 +270 @@
+				// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 				$settings = is_array( $settings ) ? $settings : maybe_unserialize( $settings );
```

### 🔵 OPTIONS_WRITE — `admin/class-blog-designer-lite-admin.php:271` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-blog-designer-lite-admin.php
+++ b/admin/class-blog-designer-lite-admin.php
@@ -271 +271 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$updated  = update_option( 'wp_blog_news_ticker', $settings );
```

### 🔵 OPTIONS_WRITE — `admin/class-blog-designer-lite-admin.php:368` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-blog-designer-lite-admin.php
+++ b/admin/class-blog-designer-lite-admin.php
@@ -368 +368 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'custom_css', wp_strip_all_tags( wp_unslash( $_POST['custom_css'] ) ) );
```

### 🔵 DESERIALIZE — `admin/class-blog-designer-lite-admin.php:386` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches maybe_unserialize, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-blog-designer-lite-admin.php
+++ b/admin/class-blog-designer-lite-admin.php
@@ -386 +386 @@
+				// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 				$settings = is_array( $settings ) ? $settings : maybe_unserialize( $settings );
```

### 🔵 OPTIONS_WRITE — `admin/class-blog-designer-lite-admin.php:387` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-blog-designer-lite-admin.php
+++ b/admin/class-blog-designer-lite-admin.php
@@ -387 +387 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$updated  = update_option( 'wp_blog_designer_settings', $settings );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-blog-designer-lite-admin.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bd_create_sample_layout`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax bd_create_sample_layout() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-blog-designer-lite-admin.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bd_submit_optin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bd_submit_optin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/class-blog-designer-lite-template.php:1620` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,AJAX-NOPRIV,SHORTCODE, key=display_author)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-blog-designer-lite-admin.php:608` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bd_create_sample_layout is [NO-GUARD | HIGH] with guard=wp_ajax_bd_create_sample_layout and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          blog-designer
Version:         3.1.8
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      update_option( 'wp_blog_designer_settings', $settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
