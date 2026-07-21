# Vulnerability Scan Report — `elementor` v4.1.5

- Generated: 2026-07-17 02:08:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3a0109a0dd56ed6675b5cd6dba30d28b76557826d36fd03ea2e8bbf6daaf3836`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 RCE — `includes/template-library/manager.php:913` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/template-library/manager.php
+++ b/includes/template-library/manager.php
@@ -913 +913 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 		$result = call_user_func( [ $this, $ajax_request ], $data );
```

### ⚪ LFI — `app/modules/import-export-customization/data/routes/export.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/modules/import-export-customization/data/routes/export.php
+++ b/app/modules/import-export-customization/data/routes/export.php
@@ -35 +35 @@
+				// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 				'include' => $request->get_param( 'include' ),
```

### ⚪ LFI — `app/modules/import-export-customization/data/routes/import.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/modules/import-export-customization/data/routes/import.php
+++ b/app/modules/import-export-customization/data/routes/import.php
@@ -36 +36 @@
+				// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 				'include' => $request->get_param( 'include' ),
```

### ⚪ LFI — `core/kits/manager.php:410` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/kits/manager.php
+++ b/core/kits/manager.php
@@ -410 +410 @@
+			// FIX: use an allowlist; validate_file($_GET['force_delete_kit']) and restrict to a known base dir
 			isset( $_GET['force_delete_kit'] ) ||  // phpcs:ignore -- nonce validation is not require here.
```

### ⚪ LFI — `core/logger/log-reporter.php:37` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/logger/log-reporter.php
+++ b/core/logger/log-reporter.php
@@ -37 +37 @@
+		// FIX: use an allowlist; validate_file($_GET[ self::CLEAR_LOG_ACTION ]) and restrict to a known base dir
 		if ( empty( $_GET[ self::CLEAR_LOG_ACTION ] ) ) { // phpcs:ignore -- nonce validation is not require here.
```

### ⚪ RCE — `includes/template-library/sources/local.php:1615` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/template-library/sources/local.php
+++ b/includes/template-library/sources/local.php
@@ -1615 +1615 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $template_label ) + allowlist
 			$template_label = call_user_func( [ $document_types[ $template_type ], 'get_title' ] );
```

## Cross-verified false positives

### ⚫ XSS — `core/admin/feedback.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/feedback.php
+++ b/core/admin/feedback.php
@@ -131 +131 @@
+							// FIX: esc_html( $reason_key )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="elementor-deactivate-feedback-<?php echo esc_attr( $reason_key ); ?>" class="elementor-deactivate-feedback-dialog-input" type="radio" name="reason_key" value="<?php echo esc_attr( $reason_key ); ?>" />
```

### ⚫ XSS — `core/admin/feedback.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/feedback.php
+++ b/core/admin/feedback.php
@@ -132 +132 @@
+							// FIX: esc_html( $reason_key )   /* or esc_attr / wp_kses_post depending on context */
 							<label for="elementor-deactivate-feedback-<?php echo esc_attr( $reason_key ); ?>" class="elementor-deactivate-feedback-dialog-label"><?php echo esc_html( $reason['title'] ); ?></label>
```

### ⚫ XSS — `core/admin/feedback.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/feedback.php
+++ b/core/admin/feedback.php
@@ -134 +134 @@
+								// FIX: esc_html( $reason_key )   /* or esc_attr / wp_kses_post depending on context */
 								<input class="elementor-feedback-text" type="text" name="reason_<?php echo esc_attr( $reason_key ); ?>" placeholder="<?php echo esc_attr( $reason['input_placeholder'] ); ?>" />
```

### ⚫ XSS — `core/common/modules/connect/apps/base-app.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/common/modules/connect/apps/base-app.php
+++ b/core/common/modules/connect/apps/base-app.php
@@ -670 +670 @@
+					// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 					'elementor/connect/success/<?php echo esc_attr( Utils::get_super_global_value( $_REQUEST, 'callback_id' ) ); //phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Nonce verification is not required here. ?>',
```

### ⚫ XSS — `modules/ai/preferences.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ai/preferences.php
+++ b/modules/ai/preferences.php
@@ -72 +72 @@
+						// FIX: esc_html( $ai_value )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="<?php echo esc_attr( static::ENABLE_AI ); ?>" id="<?php echo esc_attr( static::ENABLE_AI ); ?>" type="checkbox" value="1"<?php checked( '1', $ai_value ); ?> />
```

---

```
======================================
Round Summary

Target:          elementor
Version:         4.1.5
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 5
Root Cause:      $result = call_user_func( [ $this, $ajax_request ], $data );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
