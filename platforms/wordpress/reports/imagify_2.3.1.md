# Vulnerability Scan Report — `imagify` v2.3.1

- Generated: 2026-07-31 12:43:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `55a2b75e1e68fc1a55947ce0565af4024af2396919c064c5b9d4fba2f08b6558`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 4 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `inc/classes/class-imagify-settings.php:409` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-imagify-settings.php
+++ b/inc/classes/class-imagify-settings.php
@@ -409 +409 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_site_option( $option, $value );
```

## Cross-verified false positives

### ⚫ XSS — `inc/classes/class-imagify-settings.php:574` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-imagify-settings.php
+++ b/inc/classes/class-imagify-settings.php
@@ -574 +574 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="hidden" name="' . esc_attr( $this->option_name . '[' . $args['option_name'] ) . '-reversed][]" value="' . esc_attr( $value ) . '" />';
```

### ⚫ XSS — `inc/classes/class-imagify-settings.php:578` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-imagify-settings.php
+++ b/inc/classes/class-imagify-settings.php
@@ -578 +578 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" value="<?php echo esc_attr( $value ); ?>" id="<?php echo esc_attr( $input_id ); ?>" <?php echo $args['attributes']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?> <?php checked( $checked ); ?> <?php disabled( $disabled ); ?> />
```

### ⚫ XSS — `inc/classes/class-imagify-settings.php:685` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-imagify-settings.php
+++ b/inc/classes/class-imagify-settings.php
@@ -685 +685 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="radio" value="<?php echo esc_attr( $value ); ?>" id="<?php echo esc_attr( $input_id ); ?>" <?php echo $args['attributes']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?> <?php checked( $current_value, $value ); ?> />
```

### ⚫ XSS — `inc/classes/class-imagify-settings.php:759` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-imagify-settings.php
+++ b/inc/classes/class-imagify-settings.php
@@ -759 +759 @@
+			// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="radio" value="<?php echo esc_attr( $value ); ?>" id="<?php echo esc_attr( $input_id ); ?>"<?php echo $args['attributes']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?> <?php checked( $current_value, $value ); ?> />
```

---

```
======================================
Round Summary

Target:          imagify
Version:         2.3.1
Finding:         options_write via update_site_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      update_site_option( $option, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
