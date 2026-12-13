# Vulnerability Scan Report — `full-site-editing` v4.30505

- Generated: 2026-12-12 11:37:04Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e235f1e776319b23f293bcbf6d718c8e6b98c118048574437a131a7624e1635`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `starter-page-templates/class-wp-rest-sideload-image-controller.php:144` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/starter-page-templates/class-wp-rest-sideload-image-controller.php
+++ b/starter-page-templates/class-wp-rest-sideload-image-controller.php
@@ -144 +144 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 		$response->header( 'Location', rest_url( sprintf( '%s/%s/%d', 'wp/v2', 'media', $attachment->ID ) ) );
```

### 🟠 HEADER_INJECTION — `starter-page-templates/class-wp-rest-sideload-image-controller.php:144` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/starter-page-templates/class-wp-rest-sideload-image-controller.php
+++ b/starter-page-templates/class-wp-rest-sideload-image-controller.php
@@ -144 +144 @@
+		// FIX: strip CR/LF and sanitize before header( $response )
 		$response->header( 'Location', rest_url( sprintf( '%s/%s/%d', 'wp/v2', 'media', $attachment->ID ) ) );
```

### 🟠 OPTIONS_WRITE — `wpcom-block-editor-nux/class-wp-rest-wpcom-block-editor-seller-celebration-modal-controller.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wpcom-block-editor-nux/class-wp-rest-wpcom-block-editor-seller-celebration-modal-controller.php
+++ b/wpcom-block-editor-nux/class-wp-rest-wpcom-block-editor-seller-celebration-modal-controller.php
@@ -99 +99 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'has_seen_seller_celebration_modal', $params['has_seen_seller_celebration_modal'] );
```

### 🟠 OPTIONS_WRITE — `wpcom-block-editor-nux/class-wp-rest-wpcom-block-editor-sharing-modal-controller.php:86` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wpcom-block-editor-nux/class-wp-rest-wpcom-block-editor-sharing-modal-controller.php
+++ b/wpcom-block-editor-nux/class-wp-rest-wpcom-block-editor-sharing-modal-controller.php
@@ -86 +86 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'wpcom_sharing_modal_dismissed', $params['wpcom_sharing_modal_dismissed'] );
```

### 🟠 OPTIONS_WRITE — `wpcom-block-editor-nux/class-wp-rest-wpcom-block-editor-video-celebration-modal-controller.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wpcom-block-editor-nux/class-wp-rest-wpcom-block-editor-video-celebration-modal-controller.php
+++ b/wpcom-block-editor-nux/class-wp-rest-wpcom-block-editor-video-celebration-modal-controller.php
@@ -99 +99 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'has_seen_video_celebration_modal', $params['has_seen_video_celebration_modal'] );
```

### ⚪ LFI — `phpunit/bootstrap.php:18` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/phpunit/bootstrap.php
+++ b/phpunit/bootstrap.php
@@ -18 +18 @@
+// FIX: use an allowlist; validate_file($_tests_dir) and restrict to a known base dir
 require_once $_tests_dir . '/includes/functions.php';
```

### ⚪ LFI — `phpunit/bootstrap.php:55` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/phpunit/bootstrap.php
+++ b/phpunit/bootstrap.php
@@ -55 +55 @@
+// FIX: use an allowlist; validate_file($_tests_dir) and restrict to a known base dir
 require $_tests_dir . '/includes/bootstrap.php';
```

---

```
======================================
Round Summary

Target:          full-site-editing
Version:         4.30505
Finding:         open_redirect via header_location
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $response->header( 'Location', rest_url( sprintf( '%s/%s/%d', 'wp/v2', 'media', 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
