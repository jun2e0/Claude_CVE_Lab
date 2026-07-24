# Vulnerability Scan Report — `ultimate-post` v5.0.34

- Generated: 2026-07-24 08:33:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17e3ee2eacb0c99e63652371c1c66a1bb5a9dbc45cb9bf01a806316a12e3cd2b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Styles.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable_google_font`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax disable_google_font_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `addons/builder/Builder.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/builder/Builder.php
+++ b/addons/builder/Builder.php
@@ -277 +277 @@
-		<input type="hidden" name="postx-type" value="<?php echo esc_attr(isset($_GET['postx_type']) ? sanitize_text_field($_GET['postx_type']) : $p_type); // @codingStandardsIgnoreLine 
+		// FIX: esc_html( $_GET['postx_type'] )   /* or esc_attr / wp_kses_post depending on context */
+		<input type="hidden" name="postx-type" value="<?php echo esc_attr(isset($_GET['postx_type']) ? sanitize_text_field($_GET['postx_type']) : $p_type); // @codingStandardsIgnoreLine
```

### ⚫ XSS — `blocks/Dark_Light.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/Dark_Light.php
+++ b/blocks/Dark_Light.php
@@ -78 +78 @@
+				// FIX: esc_html( $dlMode )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="ultp-dl-after-before-con ultp-dl-light <?php echo $dlMode == 'ultplight' ? '' : 'inactive'; ?> <?php esc_attr_e( $reverseSwitcher ); ?>" data-iconlay="<?php esc_attr_e( $layout ); ?>" data-iconsize="<?php esc_attr_e( $iconSize ); ?>" data-iconrev="<?php esc_attr_e( $reverseSwitcher ); ?>">
```

### ⚫ XSS — `blocks/Dark_Light.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/Dark_Light.php
+++ b/blocks/Dark_Light.php
@@ -101 +101 @@
+				// FIX: esc_html( $dlMode )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="ultp-dl-after-before-con ultp-dl-dark <?php echo $dlMode == 'ultplight' ? 'inactive' : ''; ?> <?php esc_attr_e( $reverseSwitcher ); ?>" data-iconlay="<?php esc_attr_e( $layout ); ?>" data-iconsize="<?php esc_attr_e( $iconSize ); ?>" data-iconrev="<?php esc_attr_e( $reverseSwitcher ); ?>">
```

---

```
======================================
Round Summary

Target:          ultimate-post
Version:         5.0.34
Finding:         broken_access_control via authed-ajax:disable_google_font
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_disable_google_font -> disable_google_font_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
