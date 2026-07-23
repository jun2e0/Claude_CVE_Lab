# Vulnerability Scan Report — `custom-css-js` v3.53

- Generated: 2026-07-23 00:36:05Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `7c2f83095499410bb4b65bfa50e2ffc9d63b5ffe10fd1f7fcfbb6295a44faf79`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 PATH_TRAVERSAL — `includes/admin-screens.php:1320` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_put_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin-screens.php
+++ b/includes/admin-screens.php
@@ -1320 +1320 @@
+			// FIX: sanitize_file_name( basename( $file_name ) ) + base-dir containment check
 			@file_put_contents( CCJ_UPLOAD_DIR . '/' . $file_name, $file_content );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin-warnings.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ccj_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `includes/admin-screens.php:1325` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-screens.php
+++ b/includes/admin-screens.php
@@ -1325 +1325 @@
+				// FIX: sanitize_file_name( basename( $slug ) ) + base-dir containment check
 				@file_put_contents( CCJ_UPLOAD_DIR . '/' . sanitize_file_name( $slug ) . '.' . $options['language'], $file_content );
```

### ⚫ XSS — `includes/admin-screens.php:1679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-screens.php
+++ b/includes/admin-screens.php
@@ -1679 +1679 @@
+				// FIX: esc_html( $permalink )   /* or esc_attr / wp_kses_post depending on context */
 				<span id="sample-permalink"><a href="<?php echo esc_url( $permalink ); ?>"><?php echo esc_html( CCJ_UPLOAD_URL ) . '/'; ?><span id="editable-post-name"><?php echo esc_html( $filename ); ?></span>.<?php echo esc_html( $filetype ); ?></a></span>
```

### ⚫ XSS — `includes/admin-screens.php:1681` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-screens.php
+++ b/includes/admin-screens.php
@@ -1681 +1681 @@
+				// FIX: esc_html( $filetype )   /* or esc_attr / wp_kses_post depending on context */
 				<span id="editable-post-name-full" data-filetype="<?php echo $filetype; ?>"><?php echo esc_html( $filename ); ?></span>
```

---

```
======================================
Round Summary

Target:          custom-css-js
Version:         3.53
Finding:         path_traversal via file_put_contents
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      @file_put_contents( CCJ_UPLOAD_DIR . '/' . $file_name, $file_content );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
