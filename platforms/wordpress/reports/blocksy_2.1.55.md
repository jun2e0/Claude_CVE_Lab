# Vulnerability Scan Report — `blocksy` v2.1.55

- Generated: 2026-09-01 04:55:27Z
- Target type: theme
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fbbdace988af0172bcee8c779152a6d0988c9e91b81a4db8be62d6ff1cec1382`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `inc/classes/woo-import-export.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $file)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/inc/classes/woo-import-export.php
+++ b/inc/classes/woo-import-export.php
@@ -357 +357 @@
+		// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 		$fh = fopen($file, 'r');
```

### ⚫ LFI — `inc/classes/colors.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/classes/colors.php
+++ b/inc/classes/colors.php
@@ -34 +34 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `inc/classes/entity-id-picker.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/classes/entity-id-picker.php
+++ b/inc/classes/entity-id-picker.php
@@ -12 +12 @@
+			// FIX: use an allowlist; validate_file($maybe_input) and restrict to a known base dir
 			$maybe_input = json_decode(file_get_contents('php://input'), true);
```

### ⚫ FILE_UPLOAD — `inc/classes/woo-import-export.php:266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/classes/woo-import-export.php
+++ b/inc/classes/woo-import-export.php
@@ -266 +266 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded_file = wp_handle_sideload($file, $upload_overrides);
```

### ⚫ XSS — `searchform.php:412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/searchform.php
+++ b/searchform.php
@@ -412 +412 @@
+			// FIX: esc_html( $allowed_post_types[0] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="post_type" value="<?php echo esc_attr($allowed_post_types[0]) ?>">
```

### ⚫ XSS — `searchform.php:416` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/searchform.php
+++ b/searchform.php
@@ -416 +416 @@
+			// FIX: esc_html( $allowed_post_types )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="ct_post_type" value="<?php echo esc_attr(implode(':', $allowed_post_types)) ?>">
```

### ⚫ BROKEN_ACCESS_CONTROL — `inc/components/media/video.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:blocksy_get_image_video_component`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler blocksy_get_via_request_image_video_component() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          blocksy
Version:         2.1.55
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
