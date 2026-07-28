# Vulnerability Scan Report — `imagekit` v5.0.1

- Generated: 2026-07-28 01:33:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d6148500f320e6b3450fa3893d7698cd828c7f4d2906a4856e7a8e7680e054d4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 RCE — `php/ui/class-component.php:715` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [interprocedural (param $struct)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/php/ui/class-component.php
+++ b/php/ui/class-component.php
@@ -715 +715 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $enabled ) + allowlist
 					if ( is_callable( $enabled ) && ! call_user_func( $enabled ) ) {
```

### 🟠 RCE — `php/ui/component/class-toggle.php:226` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/php/ui/component/class-toggle.php
+++ b/php/ui/component/class-toggle.php
@@ -226 +226 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 		return true === $this->setting->get_param( 'readonly', false ) || ( is_callable( $this->setting->get_param( 'readonly', false ) ) && call_user_func( $this->setting->get_param( 'readonly' ) ) );
```

### ⚪ XSS — `php/ui/class-component.php:337` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/php/ui/class-component.php
+++ b/php/ui/class-component.php
@@ -337 +337 @@
+		// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 		echo $return; // phpcs:ignore WordPress.Security.EscapeOutput
```

## Cross-verified false positives

### ⚫ XSS — `ui-definitions/components/settings.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui-definitions/components/settings.php
+++ b/ui-definitions/components/settings.php
@@ -19 +19 @@
+		// FIX: esc_html( $active_slug )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="imagekit-active-slug" value="<?php echo esc_attr( $active_slug ); ?>"/>
```

### ⚫ XSS — `ui-definitions/components/settings.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui-definitions/components/settings.php
+++ b/ui-definitions/components/settings.php
@@ -20 +20 @@
+		// FIX: esc_html( $active_slug )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="ik-column <?php echo esc_html( 'column-' . $active_slug ); ?>">
```

---

```
======================================
Round Summary

Target:          imagekit
Version:         5.0.1
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      if ( is_callable( $enabled ) && ! call_user_func( $enabled ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
