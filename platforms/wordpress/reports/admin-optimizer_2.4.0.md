# Vulnerability Scan Report — `admin-optimizer` v2.4.0

- Generated: 2026-07-18 03:38:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `30781b40419dd2faf58a37b03d4e5b29bfe16f4ea5f123e9896d8bc55e0d039d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🔵 LFI — `sections/export-import/export-import.php:319` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sections/export-import/export-import.php
+++ b/sections/export-import/export-import.php
@@ -319 +319 @@
+		// FIX: use an allowlist; validate_file($raw_contents) and restrict to a known base dir
 		$raw_contents = file_get_contents( $import_file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

## Cross-verified false positives

### ⚫ XSS — `modules/custom-post-status/settings/poststatus-settings.php:510` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/custom-post-status/settings/poststatus-settings.php
+++ b/modules/custom-post-status/settings/poststatus-settings.php
@@ -510 +510 @@
+							// FIX: esc_html( $post_status )   /* or esc_attr / wp_kses_post depending on context */
 							<td><input name="poststatus[name]" id="name" type="text" value="<?php echo esc_attr( $post_status->name ); ?>" size="40" aria-required="true" aria-describedby="name-description">
```

### ⚫ XSS — `modules/custom-post-status/settings/poststatus-settings.php:516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/custom-post-status/settings/poststatus-settings.php
+++ b/modules/custom-post-status/settings/poststatus-settings.php
@@ -516 +516 @@
+							// FIX: esc_html( $post_status )   /* or esc_attr / wp_kses_post depending on context */
 							<td><input name="poststatus[slug]" id="slug" type="text" value="<?php echo esc_attr( $post_status->slug ); ?>" size="40" aria-describedby="slug-description">
```

### ⚫ XSS — `modules/custom-post-status/settings/poststatus-settings.php:521` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/custom-post-status/settings/poststatus-settings.php
+++ b/modules/custom-post-status/settings/poststatus-settings.php
@@ -521 +521 @@
+							// FIX: esc_html( $post_status )   /* or esc_attr / wp_kses_post depending on context */
 							<td><div id="wp-description-wrap" class="wp-core-ui wp-editor-wrap"><textarea class="wp-editor-area" rows="20" autocomplete="off" cols="40" name="poststatus[description]" id="description"><?php echo esc_html( $post_status->description ); ?></textarea>
```

### ⚫ XSS — `modules/form-builder/includes/form-builder-entries.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/form-builder/includes/form-builder-entries.php
+++ b/modules/form-builder/includes/form-builder-entries.php
@@ -104 +104 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( isset( $_REQUEST['page'] ) ? sanitize_key( wp_unslash( $_REQUEST['page'] ) ) : '' ); ?>" /> <?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
```

---

```
======================================
Round Summary

Target:          admin-optimizer
Version:         2.4.0
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      $raw_contents = file_get_contents( $import_file ); // phpcs:ignore WordPress.WP.
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
