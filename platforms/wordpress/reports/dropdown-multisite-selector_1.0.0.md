# Vulnerability Scan Report — `dropdown-multisite-selector` v1.0.0

- Generated: 2026-09-16 04:14:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ace80643356b6420863fab6c5782319205019deb967905c9736973258cdae902`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 6 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `functions/ajax.php:83` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -83 +83 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ( ! update_option( 'dms_select_name', $name ) ) {
```

### 🔵 OPTIONS_WRITE — `functions/ajax.php:90` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -90 +90 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ( ! update_option( 'dms_options', $options ) ) {
```

### 🔵 OPTIONS_WRITE — `functions/ajax.php:97` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -97 +97 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ( ! update_option( 'dms_multisite', $multisite ) ) {
```

### 🔵 OPTIONS_WRITE — `functions/ajax.php:104` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -104 +104 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ( ! update_option( 'dms_sorting', $sorting ) ) {
```

### 🔵 OPTIONS_WRITE — `functions/ajax.php:111` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -111 +111 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ( ! update_option( 'dms_behaviour', $behaviour ) ) {
```

### 🔵 OPTIONS_WRITE — `functions/ajax.php:118` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -118 +118 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if ( ! update_option( 'dms_placeholder', $placeholder ) ) {
```

### 🔶 XSS — `templates/dms-admin.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=dms_multisite)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/dms-admin.php:154` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=dms_multisite)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dropdown-multisite-selector
Version:         1.0.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      if ( ! update_option( 'dms_select_name', $name ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
