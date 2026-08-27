# Vulnerability Scan Report — `wpextended` v3.2.7

- Generated: 2026-08-27 01:15:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e1b1b941dc03036ad2b8138289231bfca0acb65f7d23aa30a6943d241d63b33a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 6 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `modules/post-type-order/Bootstrap.php:146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/modules/post-type-order/Bootstrap.php
+++ b/modules/post-type-order/Bootstrap.php
@@ -146 +146 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirectUrl, home_url() ) )
 wp_redirect($redirectUrl, 302, "WP Extended: Post Type Order");
```

### 🔵 LFI — `admin/SettingsPage.php:213` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/SettingsPage.php
+++ b/admin/SettingsPage.php
@@ -213 +213 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         $include = $request->get_param('include');
```

### 🔵 LFI — `admin/SettingsPage.php:214` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/SettingsPage.php
+++ b/admin/SettingsPage.php
@@ -214 +214 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if (!is_array($include) || empty($include)) {
```

### 🔵 LFI — `admin/SettingsPage.php:215` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/SettingsPage.php
+++ b/admin/SettingsPage.php
@@ -215 +215 @@
+            // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
             $include = array('global', 'modules');
```

### 🔵 LFI — `admin/SettingsPage.php:229` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/SettingsPage.php
+++ b/admin/SettingsPage.php
@@ -229 +229 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if (in_array('global', $include, true)) {
```

### 🔵 LFI — `admin/SettingsPage.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/SettingsPage.php
+++ b/admin/SettingsPage.php
@@ -234 +234 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if (in_array('modules', $include, true)) {
```

### 🔵 LFI — `admin/SettingsPage.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/SettingsPage.php
+++ b/admin/SettingsPage.php
@@ -254 +254 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if (in_array('code_snippets', $include, true) && class_exists('Wpextended\\Modules\\CodeSnippets\\Includes\\SnippetManager')) {
```

### 🔶 AUTH_BYPASS — `modules/user-switching/Bootstrap.php:1187` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in wpextended_user_switching_switch_to_user - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `modules/user-switching/Bootstrap.php:1188` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in wpextended_user_switching_switch_to_user - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpextended
Version:         3.2.7
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      wp_redirect($redirectUrl, 302, "WP Extended: Post Type Order");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
