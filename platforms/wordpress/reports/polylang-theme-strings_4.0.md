# Vulnerability Scan Report — `polylang-theme-strings` v4.0

- Generated: 2026-08-18 00:42:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3a74fb223d446b412bfddb7c3eaceae6014f2be52c28315bd11f1bd10f1b8c48`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ OPTIONS_WRITE — `actions.php:6` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/actions.php
+++ b/actions.php
@@ -6 +6 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $k = 'search_native_wp_functions'; update_option(self::$prefix . $_REQUEST['_action'] . '_' . $k, (isset($d[$k]) && (int)$d[$k] ? 1 : 0));
```

### ⚪ OPTIONS_WRITE — `actions.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/actions.php
+++ b/actions.php
@@ -7 +7 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $k = 'search_plugins_strings'; update_option(self::$prefix . $_REQUEST['_action'] . '_' . $k, (isset($d[$k]) && (int)$d[$k] ? 1 : 0));
```

### 🔶 XSS — `templates/admin-page-settings.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=settings_)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page-settings.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=settings_)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          polylang-theme-strings
Version:         4.0
Finding:         options_write via update_option
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $k = 'search_native_wp_functions'; update_option(self::$prefix . $_REQUEST['_act
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
