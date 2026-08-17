# Vulnerability Scan Report — `dashboard-welcome-for-beaver-builder` v1.0.8

- Generated: 2026-08-17 06:57:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `558d17255d1e9f2ac1ff6e39d931e370f40a2d2807f5f912b63b8156ca0cdd95`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `classes/class-dw-admin.php:370` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/classes/class-dw-admin.php
+++ b/classes/class-dw-admin.php
@@ -370 +370 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( $option, $value );
```

### 🔵 OPTIONS_WRITE — `classes/class-dw-admin.php:289` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-dw-admin.php
+++ b/classes/class-dw-admin.php
@@ -289 +289 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         self::update_option( 'bbpd_template', $_POST['bbpd_template'] );
```

### 🔵 OPTIONS_WRITE — `classes/class-dw-admin.php:290` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-dw-admin.php
+++ b/classes/class-dw-admin.php
@@ -290 +290 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         self::update_option( 'bbpd_template_dismissible', $_POST['bbpd_template_dismissible'] );
```

### 🔵 OPTIONS_WRITE — `classes/class-dw-admin.php:293` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-dw-admin.php
+++ b/classes/class-dw-admin.php
@@ -293 +293 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             self::update_option( 'bbpd_template_site', $_POST['bbpd_template_site'] );
```

---

```
======================================
Round Summary

Target:          dashboard-welcome-for-beaver-builder
Version:         1.0.8
Finding:         options_write via update_site_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_site_option( $option, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
