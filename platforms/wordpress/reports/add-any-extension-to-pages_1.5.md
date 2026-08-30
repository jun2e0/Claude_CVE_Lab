# Vulnerability Scan Report — `add-any-extension-to-pages` v1.5

- Generated: 2026-08-28 13:26:50Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dbac7a3661602a0edb1d785fc0387ba2bd0901aaca504916034b2b67ee8d0d53`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `add-any-extension-to-pages.php:170` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/add-any-extension-to-pages.php
+++ b/add-any-extension-to-pages.php
@@ -170 +170 @@
+// FIX: esc_html( $aaetp_extension )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input class='textbox' type='text' name='aaetp_extension' id='aaetp_extension' value='$aaetp_extension' />";
```

### 🔵 OPTIONS_WRITE — `add-any-extension-to-pages.php:147` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/add-any-extension-to-pages.php
+++ b/add-any-extension-to-pages.php
@@ -147 +147 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'aaetp_plugin_settings', $_POST );
```

## Cross-verified false positives

### ⚫ XSS — `add-any-extension-to-pages.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/add-any-extension-to-pages.php
+++ b/add-any-extension-to-pages.php
@@ -89 +89 @@
+	// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 	exit( var_dump( $_GET ) );
```

### ⚫ XSS — `add-any-extension-to-pages.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-any-extension-to-pages.php
+++ b/add-any-extension-to-pages.php
@@ -158 +158 @@
+		// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 		<form method="post" action="<?php echo esc_url( $_SERVER["REQUEST_URI"] ); ?>">
```

---

```
======================================
Round Summary

Target:          add-any-extension-to-pages
Version:         1.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo "<input class='textbox' type='text' name='aaetp_extension' id='aaetp_extens
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
