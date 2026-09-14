# Vulnerability Scan Report — `honeypot` v2.4.02

- Generated: 2026-09-13 23:37:29Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f86d05971685cb53eeaf020fd19c3371cb6f26813780a4ee9596d6793ee2b149`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 5 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/views/wpa_main.php:44` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/views/wpa_main.php
+++ b/includes/views/wpa_main.php
@@ -44 +44 @@
+                // FIX: use an allowlist; validate_file($wpa_tabs[$currentTab]) and restrict to a known base dir
                 <?php include($wpa_tabs[$currentTab]['path']); ?>
```

### 🔵 OPTIONS_WRITE — `includes/wpa_functions.php:37` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wpa_functions.php
+++ b/includes/wpa_functions.php
@@ -37 +37 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('wpa_field_name',sanitize_title_with_dashes($_POST['wpa_field_name']));
```

### 🔵 OPTIONS_WRITE — `includes/wpa_functions.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wpa_functions.php
+++ b/includes/wpa_functions.php
@@ -38 +38 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('wpa_error_message',sanitize_text_field(stripslashes($_POST['wpa_error_message'])));
```

### 🔵 OPTIONS_WRITE — `includes/wpa_functions.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wpa_functions.php
+++ b/includes/wpa_functions.php
@@ -39 +39 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('wpa_disable_test_widget',sanitize_text_field($_POST['wpa_disable_test_widget']));
```

### 🔵 OPTIONS_WRITE — `includes/wpa_functions.php:40` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wpa_functions.php
+++ b/includes/wpa_functions.php
@@ -40 +40 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('wpa_disable_jquery', sanitize_text_field($_POST['wpa_disable_jquery']));
```

### ⚪ XSS — `includes/views/wpa_main.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/views/wpa_main.php
+++ b/includes/views/wpa_main.php
@@ -36 +36 @@
+            // FIX: esc_html( $tabKey )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo admin_url(); ?>admin.php?page=wp-armour&tab=<?php echo $tabKey; ?>" class="nav-tab <?php echo $currentTab == $tabKey?'nav-tab-active':''; ?>"><?php echo $tabData['name']; ?></a>
```

### 🔶 XSS — `includes/views/wpa_settings.php:37` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpa_disable_test_widget)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/views/wpa_settings.php:38` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpa_disable_test_widget)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/views/wpa_settings.php:48` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpa_disable_jquery)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/views/wpa_settings.php:49` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpa_disable_jquery)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/views/wpa_main.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          honeypot
Version:         2.4.02
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      <?php include($wpa_tabs[$currentTab]['path']); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
