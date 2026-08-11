# Vulnerability Scan Report — `pdpa-thailand` v2.0.2

- Generated: 2026-08-11 22:39:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `562342889b8659156db79453a10c6d948b517aa95a90137c9539e56e9a3d09a1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### ⚪ XSS — `admin/admin.php:1839` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -1839 +1839 @@
+							// FIX: esc_html( $consent_title )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" class="regular-text" name="consent_title[]" placeholder="<?php _e('Consent title *', 'pdpa-thailand'); ?>" value="<?php echo $consent_title; ?>">
```

### ⚪ XSS — `admin/admin.php:1855` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -1855 +1855 @@
+						// FIX: esc_html( $consent_description )   /* or esc_attr / wp_kses_post depending on context */
 						<textarea class="regular-text" name="consent_description[]" rows="3"><?php echo $consent_description; ?></textarea>
```

### ⚪ XSS — `admin/admin.php:1861` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -1861 +1861 @@
+						// FIX: esc_html( $cookie_name )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" class="regular-text" name="cookie_name[]" value="<?php echo $cookie_name; ?>">
```

### ⚪ XSS — `admin/admin.php:1873` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -1873 +1873 @@
+							// FIX: esc_html( $gg_analytic_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" name="gg_analytic_id[]" value="<?php echo $gg_analytic_id; ?>" placeholder="UA-XXXXX-Y">
```

---

```
======================================
Round Summary

Target:          pdpa-thailand
Version:         2.0.2
Finding:         xss via echo
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <input type="text" class="regular-text" name="consent_title[]" placeholder="<?ph
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
