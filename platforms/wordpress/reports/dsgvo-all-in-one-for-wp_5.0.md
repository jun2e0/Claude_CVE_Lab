# Vulnerability Scan Report — `dsgvo-all-in-one-for-wp` v5.0

- Generated: 2026-07-23 13:35:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2efe9d0e9638fbfa8d74ab74dc5c7a27cbf4e2dfe2c3da3e8753e7caba39a32f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `dsgvo_all_in_one_wp.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/dsgvo_all_in_one_wp.php
+++ b/dsgvo_all_in_one_wp.php
@@ -228 +228 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		move_uploaded_file($_FILES['import_file']['tmp_name'], WP_CONTENT_DIR.'/dsgvo-all-in-one-for-wp/import.json');
```

### ⚫ XSS — `core/inc/backend_settings.php:1295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/inc/backend_settings.php
+++ b/core/inc/backend_settings.php
@@ -1295 +1295 @@
+					// FIX: esc_html( $dsgvoaiophone )   /* or esc_attr / wp_kses_post depending on context */
 					<input  class="dsdvo_input dsgvoaiophone" type="text" name="dsgvoaiophone" value="<?php echo esc_html($dsgvoaiophone); ?>"/></p>
```

### ⚫ XSS — `core/inc/backend_settings.php:1297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/inc/backend_settings.php
+++ b/core/inc/backend_settings.php
@@ -1297 +1297 @@
-					<input  class="dsdvo_input dsgvoaiofax" type="text" name="dsgvoaiofax" value="<?php echo esc_html($dsgvoaiofax); ?>"/></p>					
+					// FIX: esc_html( $dsgvoaiofax )   /* or esc_attr / wp_kses_post depending on context */
+					<input  class="dsdvo_input dsgvoaiofax" type="text" name="dsgvoaiofax" value="<?php echo esc_html($dsgvoaiofax); ?>"/></p>
```

### ⚫ XSS — `core/inc/backend_settings.php:2902` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/inc/backend_settings.php
+++ b/core/inc/backend_settings.php
@@ -2902 +2902 @@
+							// FIX: esc_html( $dsgvoaiophone )   /* or esc_attr / wp_kses_post depending on context */
 							<input  class="dsdvo_input legalform_phone" type="text" name="legalform_phone" value="<?php echo esc_html($dsgvoaiophone); ?>" readonly/>
```

### ⚫ XSS — `core/inc/backend_settings.php:2907` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/inc/backend_settings.php
+++ b/core/inc/backend_settings.php
@@ -2907 +2907 @@
+							// FIX: esc_html( $dsgvoaiofax )   /* or esc_attr / wp_kses_post depending on context */
 							<input  class="dsdvo_input legalform_fax" type="text" name="legalform_fax" value="<?php echo esc_html($dsgvoaiofax); ?>" readonly/>
```

---

```
======================================
Round Summary

Target:          dsgvo-all-in-one-for-wp
Version:         5.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
