# Vulnerability Scan Report — `wp-edit-password-protected` v2.0.5

- Generated: 2026-07-24 18:30:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `54951967ea99391ff1bd93f83496edbb84f690aba71d36047e656a94c4b744d5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/class-cpu-wp-config.php:118` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $value)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-cpu-wp-config.php
+++ b/includes/class-cpu-wp-config.php
@@ -118 +118 @@
+// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 $contents = file_get_contents( $config_path );
```

### 🟢 PATH_TRAVERSAL — `includes/class-cpu-wp-config.php:171` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $value)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-cpu-wp-config.php
+++ b/includes/class-cpu-wp-config.php
@@ -171 +171 @@
+// FIX: sanitize_file_name( basename( $written ) ) + base-dir containment check
 $written   = file_put_contents( $temp_path, $contents, LOCK_EX );
```

### 🔵 XSS — `includes/class-conditional-meta.php:89` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-conditional-meta.php
+++ b/includes/class-conditional-meta.php
@@ -89 +89 @@
+			// FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="wpepp-cond-options"<?php echo 'yes' !== $enabled ? ' style="display:none;"' : ''; ?>>
```

### 🔵 XSS — `includes/class-conditional-meta.php:149` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-conditional-meta.php
+++ b/includes/class-conditional-meta.php
@@ -149 +149 @@
+			// FIX: esc_html( $notice_on )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="wpepp-cond-notice-field"<?php echo 'yes' !== $notice_on ? ' style="display:none;"' : ''; ?>>
```

### 🔵 XSS — `includes/class-content-lock.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-content-lock.php
+++ b/includes/class-content-lock.php
@@ -88 +88 @@
+			// FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="wpepp-content-lock-fields"<?php echo 'yes' !== $enabled ? ' style="display:none;"' : ''; ?>>
```

### 🔵 XSS — `includes/class-content-lock.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-content-lock.php
+++ b/includes/class-content-lock.php
@@ -155 +155 @@
+			// FIX: esc_html( $show_excerpt )   /* or esc_attr / wp_kses_post depending on context */
 			<p class="wpepp-lock-excerpt-field" style="<?php echo 'yes' !== $show_excerpt ? 'display:none;' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          wp-edit-password-protected
Version:         2.0.5
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $contents = file_get_contents( $config_path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
