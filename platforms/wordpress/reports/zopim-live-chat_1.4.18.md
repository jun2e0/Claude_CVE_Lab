# Vulnerability Scan Report — `zopim-live-chat` v1.4.18

- Generated: 2026-08-10 03:29:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `30ed7c3317e8ec8ad58c5a57b0c9d0e3801d07dcd38fa2839d355257ec2adf73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/class-linked-view.php:33` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-linked-view.php
+++ b/includes/class-linked-view.php
@@ -33 +33 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option( Zopim_Options::ZOPIM_OPTION_WIDGET, $opts );
```

### 🔵 OPTIONS_WRITE — `includes/class-login.php:59` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-login.php
+++ b/includes/class-login.php
@@ -59 +59 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option( Zopim_Options::ZOPIM_OPTION_USERNAME, $_POST[ Zopim_Options::ZOPIM_OPTION_USERNAME ] );
```

### 🔶 XSS — `includes/class-widget.php:11` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/views/linked-view.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/views/login-form.php:26` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          zopim-live-chat
Version:         1.4.18
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      update_option( Zopim_Options::ZOPIM_OPTION_WIDGET, $opts );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
