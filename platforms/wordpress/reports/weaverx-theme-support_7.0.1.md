# Vulnerability Scan Report — `weaverx-theme-support` v7.0.1

- Generated: 2026-08-06 05:14:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `66fb2abebd8ef7dfa34ff927e2614e8da23b649109997944df9747a1fd35a90d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `admin/admin-lib-ts.php:133` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $theme)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/admin/admin-lib-ts.php
+++ b/admin/admin-lib-ts.php
@@ -133 +133 @@
+    // FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
     $contents = weaverx_f_get_contents($filename);    // use either real (pro) or file (standard) version of function
```

### 🟠 XSS — `admin/admin-saverestore4.php:171` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin-saverestore4.php
+++ b/admin/admin-saverestore4.php
@@ -171 +171 @@
+    // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
     <form enctype="multipart/form-data" action="<?php echo $_SERVER["REQUEST_URI"]; ?>" method="POST">
```

### 🟢 DESERIALIZE — `admin/admin-lib-ts.php:145` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $theme)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/admin/admin-lib-ts.php
+++ b/admin/admin-lib-ts.php
@@ -145 +145 @@
+// FIX: json_decode($restore) OR unserialize($restore, ['allowed_classes' => false])
 $restore = unserialize(substr($contents, 10));
```

### 🟢 DESERIALIZE — `admin/admin-lib-ts.php:806` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $contents)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/admin/admin-lib-ts.php
+++ b/admin/admin-lib-ts.php
@@ -806 +806 @@
+// FIX: json_decode($restore) OR unserialize($restore, ['allowed_classes' => false])
 $restore = unserialize(substr($contents, 10));
```

### 🔵 XSS — `includes/wvrx-ts-runtime-lib.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wvrx-ts-runtime-lib.php
+++ b/includes/wvrx-ts-runtime-lib.php
@@ -146 +146 @@
+        // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
         <form enctype="multipart/form-data" name='toggle_shortcode' action="<?php echo $_SERVER["REQUEST_URI"]; ?>"
```

### 🔵 XSS — `includes/wvrx-ts-runtime-lib.php:185` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wvrx-ts-runtime-lib.php
+++ b/includes/wvrx-ts-runtime-lib.php
@@ -185 +185 @@
+            // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
             <form enctype="multipart/form-data" name='toggle_shortcode' action="<?php echo $_SERVER["REQUEST_URI"]; ?>"
```

---

```
======================================
Round Summary

Target:          weaverx-theme-support
Version:         7.0.1
Finding:         lfi via file
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $contents = weaverx_f_get_contents($filename);    // use either real (pro) or fi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
