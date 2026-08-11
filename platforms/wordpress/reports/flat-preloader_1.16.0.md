# Vulnerability Scan Report — `flat-preloader` v1.16.0

- Generated: 2026-08-11 05:10:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a316cae2b0da554e5b181414aebdb4d06c49df2714b085677fea214672ed4b0a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `flat-preloader.php:100` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/flat-preloader.php
+++ b/flat-preloader.php
@@ -100 +100 @@
+// FIX: esc_html( $image_url )   /* or esc_attr / wp_kses_post depending on context */
 <img src="<?php echo $image_url; ?>" alt="<?php echo $alt; ?>">
```

### 🔵 OPTIONS_WRITE — `flat-preloader-settings.php:40` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/flat-preloader-settings.php
+++ b/flat-preloader-settings.php
@@ -40 +40 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'preloader-style', sanitize_text_field( $_REQUEST['preloader-style'] ) );
```

### 🔵 OPTIONS_WRITE — `flat-preloader-settings.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/flat-preloader-settings.php
+++ b/flat-preloader-settings.php
@@ -44 +44 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'preloader-display', sanitize_text_field( $_REQUEST['preloader-display'] ) );
```

## Cross-verified false positives

### ⚫ XSS — `flat-preloader-settings.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/flat-preloader-settings.php
+++ b/flat-preloader-settings.php
@@ -163 +163 @@
+// FIX: esc_html( $display )   /* or esc_attr / wp_kses_post depending on context */
 <tr id="fp-option-post-id" <?php echo $display !== 'custom' ? 'style="display: none;"' : ''; ?>>
```

---

```
======================================
Round Summary

Target:          flat-preloader
Version:         1.16.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      <img src="<?php echo $image_url; ?>" alt="<?php echo $alt; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
