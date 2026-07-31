# Vulnerability Scan Report — `ics-calendar` v12.1.3

- Generated: 2026-07-31 14:12:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5979164521f45c488f0c624ad5399097a2d0b0399ec14548c6481bb481017da4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 9 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `class-r34ics.php:2508` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-r34ics.php
+++ b/class-r34ics.php
@@ -2508 +2508 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('r34ics_colors_match_theme_json', !empty($_POST['colors_match_theme_json']), true);
```

### 🔵 OPTIONS_WRITE — `class-r34ics.php:2511` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-r34ics.php
+++ b/class-r34ics.php
@@ -2511 +2511 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('r34ics_colors_darkmode', !empty($_POST['colors_darkmode']));
```

### 🔵 OPTIONS_WRITE — `class-r34ics.php:2514` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-r34ics.php
+++ b/class-r34ics.php
@@ -2514 +2514 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('r34ics_give_credit', !empty($_POST['give_credit']));
```

### 🔵 OPTIONS_WRITE — `class-r34ics.php:2542` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-r34ics.php
+++ b/class-r34ics.php
@@ -2542 +2542 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('r34ics_admin_access', sanitize_text_field(wp_unslash($_POST['admin_access'] ?? 'edit_others_posts')), true);
```

### 🔵 OPTIONS_WRITE — `class-r34ics.php:2572` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-r34ics.php
+++ b/class-r34ics.php
@@ -2572 +2572 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option('r34ics_default_shortcode', $default_shortcode, false);
```

### 🔵 OPTIONS_WRITE — `class-r34ics.php:2588` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-r34ics.php
+++ b/class-r34ics.php
@@ -2588 +2588 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('r34ics_display_add_calendar_button_false', !empty($_POST['display_add_calendar_button_false']), false);
```

### 🔵 OPTIONS_WRITE — `class-r34ics.php:2605` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-r34ics.php
+++ b/class-r34ics.php
@@ -2605 +2605 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('r34ics_register_customizer', !empty($_POST['register_customizer']), true);
```

### 🔵 OPTIONS_WRITE — `class-r34ics.php:2622` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-r34ics.php
+++ b/class-r34ics.php
@@ -2622 +2622 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('r34ics_url_get_contents_legacy_method', !empty($_POST['url_get_contents_legacy_method']), false);
```

### 🔵 OPTIONS_WRITE — `class-r34ics.php:2625` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-r34ics.php
+++ b/class-r34ics.php
@@ -2625 +2625 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('r34ics_use_new_defaults_10_6', !empty($_POST['use_new_defaults_10_6']), false);
```

---

```
======================================
Round Summary

Target:          ics-calendar
Version:         12.1.3
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      update_option('r34ics_colors_match_theme_json', !empty($_POST['colors_match_them
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
