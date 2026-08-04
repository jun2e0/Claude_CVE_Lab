# Vulnerability Scan Report — `reorder-post-within-categories` v2.14.5

- Generated: 2026-08-04 00:55:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b05c3b4af56f82bfa8abb8d8dbcfd41e3436ea9429a7fef4614832c94054ccc1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `admin/class-reorder-post-within-categories-admin.php:169` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-reorder-post-within-categories-admin.php
+++ b/admin/class-reorder-post-within-categories-admin.php
@@ -169 +169 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( RPWC_OPTIONS_2, $settings );
```

### 🟢 XSS — `includes/wordpress-gurus-debug-api.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/wordpress-gurus-debug-api.php
+++ b/includes/wordpress-gurus-debug-api.php
@@ -55 +55 @@
+// FIX: esc_html( $msg )   /* or esc_attr / wp_kses_post depending on context */
 $msg .= '          + ' . $prefix . print_r( $message, true );
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/reorder-post-within-categories-settings-display.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/reorder-post-within-categories-settings-display.php
+++ b/admin/partials/reorder-post-within-categories-settings-display.php
@@ -67 +67 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form method="post" action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>">
```

---

```
======================================
Round Summary

Target:          reorder-post-within-categories
Version:         2.14.5
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      update_option( RPWC_OPTIONS_2, $settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
