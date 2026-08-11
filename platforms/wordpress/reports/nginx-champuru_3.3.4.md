# Vulnerability Scan Report — `nginx-champuru` v3.3.4

- Generated: 2026-08-11 01:28:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `64851ac9b70c3e49c806680540a21520323841012259139ec215a6d101b9efc5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 7 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/admin.class.php:209` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin.class.php
+++ b/includes/admin.class.php
@@ -209 +209 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option("nginxchampuru-cache_expires", $_POST['expires']);
```

### 🔵 OPTIONS_WRITE — `includes/admin.class.php:210` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin.class.php
+++ b/includes/admin.class.php
@@ -210 +210 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option("nginxchampuru-enable_flush", intval($_POST['enable_flush']));
```

### 🔵 OPTIONS_WRITE — `includes/admin.class.php:211` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin.class.php
+++ b/includes/admin.class.php
@@ -211 +211 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option("nginxchampuru-cache_dir", $_POST['cache_dir']);
```

### 🔵 OPTIONS_WRITE — `includes/admin.class.php:212` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin.class.php
+++ b/includes/admin.class.php
@@ -212 +212 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option("nginxchampuru-cache_levels", $_POST['cache_levels']);
```

### 🔵 OPTIONS_WRITE — `includes/admin.class.php:213` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin.class.php
+++ b/includes/admin.class.php
@@ -213 +213 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option("nginxchampuru-publish", esc_html($_POST["publish"]));
```

### 🔵 OPTIONS_WRITE — `includes/admin.class.php:214` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin.class.php
+++ b/includes/admin.class.php
@@ -214 +214 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option("nginxchampuru-comment", esc_html($_POST["comment"]));
```

### 🔵 OPTIONS_WRITE — `includes/admin.class.php:215` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin.class.php
+++ b/includes/admin.class.php
@@ -215 +215 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option("nginxchampuru-add_last_modified", intval($_POST['add_last_modified']));
```

### 🔶 RCE — `nginx-champuru.php:177` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in transientExec - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/flush-cache.class.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/flush-cache.class.php
+++ b/includes/flush-cache.class.php
@@ -73 +73 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $_GET["redirect_to"], home_url() ) )
     wp_redirect(esc_url($_GET["redirect_to"]));
```

### ⚫ OPEN_REDIRECT — `includes/flush-cache.class.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/flush-cache.class.php
+++ b/includes/flush-cache.class.php
@@ -88 +88 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $_GET["redirect_to"], home_url() ) )
     wp_redirect(esc_url($_GET["redirect_to"]));
```

---

```
======================================
Round Summary

Target:          nginx-champuru
Version:         3.3.4
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      update_option("nginxchampuru-cache_expires", $_POST['expires']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
