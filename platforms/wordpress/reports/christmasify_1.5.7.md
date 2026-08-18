# Vulnerability Scan Report — `christmasify` v1.5.7

- Generated: 2026-08-18 02:26:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `df296f226d51c999e36e57eb56b1770187c1bea2c43cccd5c0a0d3d67ebe92f4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 7 |
| 🔵 inconclusive_authgated | 10 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:85` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -85 +85 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_snowflakes', 		!empty($_POST['snowflakes']) 										? (int)$_POST['snowflakes'] 										: 0 );
```

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:86` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -86 +86 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_classy_snow', 	!empty($_POST['classy_snow']) 									? (int)$_POST['classy_snow'] 										: 0 );
```

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -87 +87 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_snow_speed', 	  !empty($_POST['snow_speed']) 									  ? sanitize_text_field( $_POST['snow_speed'] )		: 'medium' );
```

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -88 +88 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_santa', 				!empty($_POST['santa']) 												? (int)$_POST['santa'] 				  								: 0 );
```

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:89` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -89 +89 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_music', 				!empty($_POST['music']) 												? sanitize_text_field( $_POST['music'] )				: 0 );
```

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:90` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -90 +90 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_image_frame',		!empty($_POST['image_frame'])										? (int)$_POST['image_frame']										: 0 );
```

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:91` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -91 +91 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_font',					!empty($_POST['font'])													? (int)$_POST['font']					  								: 0 );
```

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:92` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -92 +92 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_homepage_only',	!empty($_POST['homepage_only'])									? (int)$_POST['homepage_only']									: 0 );
```

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:93` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -93 +93 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_date_from',			!empty($_POST['date_from'])											? sanitize_text_field( $_POST['date_from'] )	  : 0 );
```

### 🔵 OPTIONS_WRITE — `admin/class-cf-christmasification-admin.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf-christmasification-admin.php
+++ b/admin/class-cf-christmasification-admin.php
@@ -94 +94 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cf_christmasify_date_to',				!empty($_POST['date_to'])												? sanitize_text_field( $_POST['date_to'] )	  	: 0 );
```

### 🔶 XSS — `public/partials/cf-christmasification-public-display.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cf_christmasify_snowflakes)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/cf-christmasification-public-display.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cf_christmasify_classy_snow)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/cf-christmasification-public-display.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cf_christmasify_snow_speed)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/cf-christmasification-public-display.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cf_christmasify_santa)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/cf-christmasification-public-display.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cf_christmasify_music)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/cf-christmasification-public-display.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cf_christmasify_image_frame)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/cf-christmasification-public-display.php:37` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cf_christmasify_font)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          christmasify
Version:         1.5.7
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      17  FalsePositives(x-verified): 0
Root Cause:      update_option( 'cf_christmasify_snowflakes', 		!empty($_POST['snowflakes']) 				
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
