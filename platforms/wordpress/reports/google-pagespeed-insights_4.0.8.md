# Vulnerability Scan Report — `google-pagespeed-insights` v4.0.8

- Generated: 2026-07-23 12:16:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a6f0aee193ef9bcaed433ef459793f4a951d8952765d2c6d7bda6443012e9289`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 12 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `classes/class-GPI-Actions.php:639` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-GPI-Actions.php
+++ b/classes/class-GPI-Actions.php
@@ -639 +639 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$movefile = wp_handle_upload( $_FILES['xml_sitemap'], $upload_overrides );
```

### 🔵 PATH_TRAVERSAL — `classes/class-GPI-Actions.php:646` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-GPI-Actions.php
+++ b/classes/class-GPI-Actions.php
@@ -646 +646 @@
+				// FIX: sanitize_file_name( basename( $movefile['file'] ) ) + base-dir containment check
 				unlink( $movefile['file'] );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `classes/class-GPI-Actions.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/class-GPI-Actions.php
+++ b/classes/class-GPI-Actions.php
@@ -133 +133 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 		wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce', 'action', 'id', 'gpi_page_report', 'single-recheck', 'strategy' ), stripslashes( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ XSS — `classes/class-GPI-Admin.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-GPI-Admin.php
+++ b/classes/class-GPI-Admin.php
@@ -155 +155 @@
+									// FIX: esc_html( $admin_page )   /* or esc_attr / wp_kses_post depending on context */
 									<a href="<?php echo wp_nonce_url( '?page=google-pagespeed-insights&amp;render=' . $admin_page . '&amp;page_id=' . intval( $_GET['page_id'] ) . '&amp;action=abort-scan', 'gpi-abort-scan' ); ?>" class="button-gpi abort"><?php esc_html_e( 'Abort Current Scan', 'gpagespeedi' ); ?></a>
```

### ⚫ XSS — `classes/class-GPI-Admin.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-GPI-Admin.php
+++ b/classes/class-GPI-Admin.php
@@ -170 +170 @@
+								// FIX: esc_html( $admin_page )   /* or esc_attr / wp_kses_post depending on context */
 								<a id="start_scan" href="<?php echo wp_nonce_url( '?page=google-pagespeed-insights&amp;render=' . $admin_page . '&amp;page_id=' . intval( $_GET['page_id'] ) . '&amp;action=start-scan', 'gpi-start-scan' ); ?>" class="button-gpi run"><?php esc_html_e( 'Start Reporting', 'gpagespeedi' ); ?></a>
```

### ⚫ XSS — `templates/parts/messages.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/parts/messages.php
+++ b/templates/parts/messages.php
@@ -28 +28 @@
+					// FIX: esc_html( $_GET['render'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( admin_url( 'tools.php?page=google-pagespeed-insights&amp;render=' . $_GET['render'] . '&amp;action=reports_update' ) ); ?>" class="button button-primary"><?php esc_html_e( 'Recheck Pagespeed Reports Now', 'gpagespeedi' ); ?></a>
```

### ⚫ XSS — `templates/parts/modes.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/parts/modes.php
+++ b/templates/parts/modes.php
@@ -14 +14 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url( $_SERVER['REQUEST_URI'] . '&amp;action=set_view_preference&amp;strategy=desktop' ); ?>" class="button-gpi desktop<?php if ( $this->gpi_ui_options['view_preference'] == 'desktop' ) { echo esc_attr( ' active' ); } ?>"><?php esc_html_e( 'Desktop Mode', 'gpagespeedi' ); ?></a>
```

### ⚫ XSS — `templates/parts/modes.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/parts/modes.php
+++ b/templates/parts/modes.php
@@ -17 +17 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url( $_SERVER['REQUEST_URI'] . '&amp;action=set_view_preference&amp;strategy=mobile' ); ?>" class="button-gpi mobile<?php if ( $this->gpi_ui_options['view_preference'] == 'mobile' ) { echo esc_attr( ' active' ); } ?>"><?php esc_html_e( 'Mobile Mode', 'gpagespeedi' ); ?></a>
```

### ⚫ XSS — `templates/parts/navigation.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/parts/navigation.php
+++ b/templates/parts/navigation.php
@@ -15 +15 @@
+		// FIX: esc_html( $_GET['page_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url( '?page=google-pagespeed-insights&amp;render=details&amp;page_id=' . intval( $_GET['page_id'] ) ); ?>" class="nav-tab nav-tab-active nav-tab-temp"><?php esc_html_e( 'Report Details', 'gpagespeedi' ); ?></a>
```

### ⚫ XSS — `templates/parts/navigation.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/parts/navigation.php
+++ b/templates/parts/navigation.php
@@ -21 +21 @@
+		// FIX: esc_html( $_GET['snapshot_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url( '?page=google-pagespeed-insights&amp;render=view-snapshot&amp;snapshot_id=' . intval( $_GET['snapshot_id'] ) ); ?>" class="nav-tab nav-tab-active nav-tab-temp"><?php esc_html_e( 'View Snapshot', 'gpagespeedi' ); ?></a>
```

### ⚫ XSS — `templates/parts/navigation.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/parts/navigation.php
+++ b/templates/parts/navigation.php
@@ -24 +24 @@
+		// FIX: esc_html( $_GET['snapshot_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url( '?page=google-pagespeed-insights&amp;render=view-snapshot&amp;snapshot_id=' . intval( $_GET['snapshot_id'] ) . '&amp;compare_id=' . intval( $_GET['compare_id'] ) ); ?>" class="nav-tab nav-tab-active nav-tab-temp"><?php esc_html_e('Compare Snapshots', 'gpagespeedi'); ?></a>
```

### ⚫ XSS — `templates/view-snapshot.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/view-snapshot.php
+++ b/templates/view-snapshot.php
@@ -24 +24 @@
+							// FIX: esc_html( $snapshot['ID'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo intval( $snapshot['ID'] ); ?>" <?php selected( $snapshot['ID'], intval( $_GET['snapshot_id'] ) ); ?>><?php echo esc_html( date_i18n( 'M d Y g:ia', $snapshot['snaptime'] ) ); ?></option>
```

### ⚫ XSS — `templates/view-snapshot.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/view-snapshot.php
+++ b/templates/view-snapshot.php
@@ -41 +41 @@
+				// FIX: esc_html( $_GET['snapshot_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="snapshot_id" value="<?php echo intval( $_GET['snapshot_id'] ); ?>" />
```

### ⚫ XSS — `templates/view-snapshot.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/view-snapshot.php
+++ b/templates/view-snapshot.php
@@ -66 +66 @@
+// FIX: esc_html( $_GET['compare_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="<?php if ( isset( $_GET['compare_id'] ) ) { echo esc_attr( 'left half' ); } ?>">
```

---

```
======================================
Round Summary

Target:          google-pagespeed-insights
Version:         4.0.8
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 12
Root Cause:      $movefile = wp_handle_upload( $_FILES['xml_sitemap'], $upload_overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
