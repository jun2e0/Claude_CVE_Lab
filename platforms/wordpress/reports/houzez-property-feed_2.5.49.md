# Vulnerability Scan Report — `houzez-property-feed` v2.5.49

- Generated: 2026-07-25 02:22:42Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `021d5230f257529025e739d1a871ae27afa99a96d863a769674a263b7fcaf7f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 34 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-houzez-property-feed-license.php:178` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-license.php
+++ b/includes/class-houzez-property-feed-license.php
@@ -178 +178 @@
+// FIX: esc_html( $last_body_dump )   /* or esc_attr / wp_kses_post depending on context */
 $last_body_dump     = print_r( $result, true );
```

### 🟢 XSS — `includes/class-houzez-property-feed-license.php:203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-license.php
+++ b/includes/class-houzez-property-feed-license.php
@@ -203 +203 @@
+// FIX: esc_html( $last_body_dump )   /* or esc_attr / wp_kses_post depending on context */
 $last_body_dump     = print_r($body, true);
```

### 🔵 LFI — `includes/class-houzez-property-feed-ajax.php:654` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-ajax.php
+++ b/includes/class-houzez-property-feed-ajax.php
@@ -654 +654 @@
+        // FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
         $file_contents = file_get_contents($file_tmp);
```

### ⚪ XSS — `includes/views/admin-settings-notice.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-notice.php
+++ b/includes/views/admin-settings-notice.php
@@ -26 +26 @@
+		// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="notice notice-success inline"><p>' . $message . '</p></div>';
```

### ⚪ XSS — `includes/views/admin-settings-notice.php:50` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-notice.php
+++ b/includes/views/admin-settings-notice.php
@@ -50 +50 @@
+		// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="notice notice-error inline"><p>' . $message . '</p></div>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-houzez-property-feed-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:houzez_property_feed_import_properties_batch`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler import_properties_batch() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-houzez-property-feed-ajax.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:houzez_property_feed_import_properties_batch`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax import_properties_batch() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-houzez-property-feed-ajax.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:houzez_property_feed_import_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax import_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-houzez-property-feed-license.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-license.php
+++ b/includes/class-houzez-property-feed-license.php
@@ -277 +277 @@
+	                // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
 	                wp_redirect( admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-import' ) . '&tab=license&hpfsuccessmessage=' . base64_encode(__( 'License key activated', 'houzezpropertyfeed' ) ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-houzez-property-feed-license.php:291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-license.php
+++ b/includes/class-houzez-property-feed-license.php
@@ -291 +291 @@
+	    // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
 	    wp_redirect( admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-import' ) . '&tab=license&hpferrormessage=' . base64_encode( urlencode($last_error) ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-houzez-property-feed-license.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-license.php
+++ b/includes/class-houzez-property-feed-license.php
@@ -339 +339 @@
+	                // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
 	                wp_redirect( admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-import' ) . '&tab=license&hpfsuccessmessage=' . base64_encode(__( 'License key deactivated', 'houzezpropertyfeed' ) ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-houzez-property-feed-license.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-license.php
+++ b/includes/class-houzez-property-feed-license.php
@@ -352 +352 @@
+	    // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
 	    wp_redirect( admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-import' ) . '&tab=license&hpferrormessage=' . base64_encode( urlencode($last_error) ) ) );
```

### ⚫ SSRF — `includes/class-houzez-property-feed-license.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-license.php
+++ b/includes/class-houzez-property-feed-license.php
@@ -161 +161 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );
```

### ⚫ LFI — `includes/class-houzez-property-feed-export.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-export.php
+++ b/includes/class-houzez-property-feed-export.php
@@ -176 +176 @@
+                                                // FIX: use an allowlist; validate_file($finfo) and restrict to a known base dir
                                                 $finfo->file($_FILES[$format . '_' . $field['id']]['tmp_name']),
```

### ⚫ OPEN_REDIRECT — `includes/class-houzez-property-feed-license.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-license.php
+++ b/includes/class-houzez-property-feed-license.php
@@ -79 +79 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
         wp_redirect( admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field(wp_unslash($_GET['page'])) : 'houzez-property-feed-import' ) . '&tab=license&hpfsuccessmessage=' . base64_encode(__( 'License details saved', 'houzezpropertyfeed' ) ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-houzez-property-feed-settings.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-settings.php
+++ b/includes/class-houzez-property-feed-settings.php
@@ -59 +59 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
         wp_redirect( admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field(wp_unslash($_GET['page'])) : 'houzez-property-feed-import' ) . '&tab=settings&hpfsuccessmessage=' . base64_encode(__( 'Settings saved', 'houzezpropertyfeed' ) ) ) );
```

### ⚫ SSRF — `includes/class-houzez-property-feed-ajax.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-ajax.php
+++ b/includes/class-houzez-property-feed-ajax.php
@@ -50 +50 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_get( sanitize_url($_GET['url']), $args );
```

### ⚫ SSRF — `includes/class-houzez-property-feed-ajax.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-houzez-property-feed-ajax.php
+++ b/includes/class-houzez-property-feed-ajax.php
@@ -118 +118 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_get( sanitize_url($_GET['url']), $args );
```

### ⚫ XSS — `includes/views/admin-settings-automatic-imports.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-automatic-imports.php
+++ b/includes/views/admin-settings-automatic-imports.php
@@ -72 +72 @@
+			// FIX: esc_html( $_GET['hpf_filter'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li class="all"><a href="<?php echo esc_url(admin_url('admin.php?page=houzez-property-feed-import')); ?>"<?php if ( !isset($_GET['hpf_filter']) ) { echo ' class="current" aria-current="page"'; } ?>>All <span class="count">(<?php echo number_format($all_imports_count, 0); ?>)</span></a> |</li>
```

### ⚫ XSS — `includes/views/admin-settings-automatic-imports.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-automatic-imports.php
+++ b/includes/views/admin-settings-automatic-imports.php
@@ -73 +73 @@
+			// FIX: esc_html( $_GET['hpf_filter'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li class="active"><a href="<?php echo esc_url(admin_url('admin.php?page=houzez-property-feed-import&hpf_filter=active')); ?>"<?php if ( isset($_GET['hpf_filter']) && $_GET['hpf_filter'] == 'active' ) { echo ' class="current" aria-current="page"'; } ?>>Active <span class="count">(<?php echo number_format($all_imports_active, 0); ?>)</span></a> |</li>
```

### ⚫ XSS — `includes/views/admin-settings-automatic-imports.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-automatic-imports.php
+++ b/includes/views/admin-settings-automatic-imports.php
@@ -74 +74 @@
+			// FIX: esc_html( $_GET['hpf_filter'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li class="inactive"><a href="<?php echo esc_url(admin_url('admin.php?page=houzez-property-feed-import&hpf_filter=inactive')); ?>"<?php if ( isset($_GET['hpf_filter']) && $_GET['hpf_filter'] == 'inactive' ) { echo ' class="current" aria-current="page"'; } ?>>Inactive <span class="count">(<?php echo number_format($all_imports_inactive, 0); ?>)</span></a> |</li>
```

### ⚫ XSS — `includes/views/admin-settings-automatic-imports.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-automatic-imports.php
+++ b/includes/views/admin-settings-automatic-imports.php
@@ -88 +88 @@
+						// FIX: esc_html( $format )   /* or esc_attr / wp_kses_post depending on context */
 						<li class="format"><a href="<?php echo esc_url(admin_url('admin.php?page=houzez-property-feed-import&hpf_filter=format&hpf_filter_format=' . $format)); ?>"<?php if ( isset($_GET['hpf_filter']) && $_GET['hpf_filter'] == 'format' && isset($_GET['hpf_filter_format']) && $_GET['hpf_filter_format'] == $format ) { echo ' class="current" aria-current="page"'; } ?>><?php echo $format_name; ?> <span class="count">(<?php echo number_format($count, 0); ?>)</span></a> |</li>
```

### ⚫ XSS — `includes/views/admin-settings-automatic-imports.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-automatic-imports.php
+++ b/includes/views/admin-settings-automatic-imports.php
@@ -93 +93 @@
+			// FIX: esc_html( $_GET['hpf_filter'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li class="running"><a href="<?php echo esc_url(admin_url('admin.php?page=houzez-property-feed-import&hpf_filter=running')); ?>"<?php if ( isset($_GET['hpf_filter']) && $_GET['hpf_filter'] == 'running' ) { echo ' class="current" aria-current="page"'; } ?>>Running Now <span class="count">(<?php echo number_format($all_imports_running, 0); ?>)</span></a></li>
```

### ⚫ XSS — `includes/views/admin-settings-header.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-header.php
+++ b/includes/views/admin-settings-header.php
@@ -16 +16 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url(admin_url('admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-import' ))); ?>"><img src="<?php echo esc_url(untrailingslashit( plugins_url( '/', HOUZEZ_PROPERTY_FEED_PLUGIN_FILE ) ) . '/assets/images/houzez-property-feed-logo.png' ); ?>" alt=""></a>
```

### ⚫ XSS — `includes/views/admin-settings-import-settings-contact-information.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-import-settings-contact-information.php
+++ b/includes/views/admin-settings-import-settings-contact-information.php
@@ -5 +5 @@
+// FIX: esc_html( $_GET['import_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ( isset($_GET['import_id']) ) { ?><div class="notice notice-info only-updated-warning inline" style="display:none"><p><?php echo esc_html(__( 'You currently have the \'Only Import Updated Properties\' setting checked. For changes below to take effect for existing properties you\'ll need to unselect this option.', 'houzezpropertyfeed' )); ?></p></div><?php } ?>
```

### ⚫ XSS — `includes/views/admin-settings-import-settings-field-mapping.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-import-settings-field-mapping.php
+++ b/includes/views/admin-settings-import-settings-field-mapping.php
@@ -5 +5 @@
+// FIX: esc_html( $_GET['import_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ( isset($_GET['import_id']) ) { ?><div class="notice notice-info only-updated-warning inline" style="display:none"><p><?php echo esc_html(__( 'You currently have the \'Only Import Updated Properties\' setting checked. For changes below to take effect for existing properties you\'ll need to unselect this option.', 'houzezpropertyfeed' )); ?></p></div><?php } ?>
```

### ⚫ XSS — `includes/views/admin-settings-import-settings-taxonomies.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-import-settings-taxonomies.php
+++ b/includes/views/admin-settings-import-settings-taxonomies.php
@@ -5 +5 @@
+// FIX: esc_html( $_GET['import_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ( isset($_GET['import_id']) ) { ?><div class="notice notice-info only-updated-warning inline" style="display:none"><p><?php echo esc_html(__( 'You currently have the \'Only Import Updated Properties\' setting checked. For changes below to take effect for existing properties you\'ll need to unselect this option.', 'houzezpropertyfeed' )); ?></p></div><?php } ?>
```

### ⚫ XSS — `includes/views/admin-settings-logs-import.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-import.php
+++ b/includes/views/admin-settings-logs-import.php
@@ -12 +12 @@
+				// FIX: esc_html( $_POST['log_search'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="search" id="logs-search-input" name="log_search" value="<?php if ( isset($_POST['log_search']) ) { echo esc_attr(sanitize_text_field(wp_unslash($_POST['log_search']))); } ?>">
```

### ⚫ XSS — `includes/views/admin-settings-logs-search-import.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-search-import.php
+++ b/includes/views/admin-settings-logs-search-import.php
@@ -12 +12 @@
+				// FIX: esc_html( $_POST['log_search'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="search" id="logs-search-input" name="log_search" value="<?php if ( isset($_POST['log_search']) ) { echo esc_attr(sanitize_text_field(wp_unslash($_POST['log_search']))); } ?>">
```

### ⚫ XSS — `includes/views/admin-settings-logs-search-import.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-search-import.php
+++ b/includes/views/admin-settings-logs-search-import.php
@@ -31 +31 @@
+				// FIX: esc_html( $_POST['log_search'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<p>No logs found containing the term \'' . esc_html(sanitize_text_field(wp_unslash($_POST['log_search']))) . '\'</p>';
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-export.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-export.php
+++ b/includes/views/admin-settings-logs-view-export.php
@@ -18 +18 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url(admin_url('admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-export' ) . '&tab=logs' . ( isset($_GET['export_id']) ? '&export_id=' . (int)$_GET['export_id'] : '' ) . $extra_query_string )); ?>" class="button">Back To Logs</a>
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-export.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-export.php
+++ b/includes/views/admin-settings-logs-view-export.php
@@ -23 +23 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' <a href="' . esc_url(admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-export' ) . '&tab=logs&action=view&log_id=' . (int)$previous_instance . ( isset($_GET['export_id']) ? '&export_id=' . (int)$_GET['export_id'] : '' ) . $extra_query_string )) . '" class="button">Previous Log</a> ';
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-export.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-export.php
+++ b/includes/views/admin-settings-logs-view-export.php
@@ -27 +27 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' <a href="' . esc_url(admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-export' ) . '&tab=logs&action=view&log_id=' . (int)$next_instance . ( isset($_GET['export_id']) ? '&export_id=' . (int)$_GET['export_id'] : '' ) . $extra_query_string )) . '" class="button">Next Log</a> ';
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-export.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-export.php
+++ b/includes/views/admin-settings-logs-view-export.php
@@ -39 +39 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url(admin_url('admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-export' ) . '&tab=logs' . ( isset($_GET['export_id']) ? '&export_id=' . (int)$_GET['export_id'] : '' ) . $extra_query_string )); ?>" class="button">Back To Logs</a>
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-export.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-export.php
+++ b/includes/views/admin-settings-logs-view-export.php
@@ -44 +44 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' <a href="' . esc_url(admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-export' ) . '&tab=logs&action=view&log_id=' . (int)$previous_instance . ( isset($_GET['export_id']) ? '&export_id=' . (int)$_GET['export_id'] : '' ) . $extra_query_string )) . '" class="button">Previous Log</a> ';
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-export.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-export.php
+++ b/includes/views/admin-settings-logs-view-export.php
@@ -48 +48 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' <a href="' . esc_url(admin_url( 'admin.php?page=' . ( isset($_GET['page']) ? sanitize_text_field($_GET['page']) : 'houzez-property-feed-export' ) . '&tab=logs&action=view&log_id=' . (int)$next_instance . ( isset($_GET['export_id']) ? '&export_id=' . (int)$_GET['export_id'] : '' ) . $extra_query_string )) . '" class="button">Next Log</a> ';
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-import.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-import.php
+++ b/includes/views/admin-settings-logs-view-import.php
@@ -18 +18 @@
+			// FIX: esc_html( $_GET['import_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url(admin_url('admin.php?page=houzez-property-feed-import&tab=logs' . ( isset($_GET['import_id']) ? '&import_id=' . (int)$_GET['import_id'] : '' ) . $extra_query_string )); ?>" class="button">Back To Logs</a>
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-import.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-import.php
+++ b/includes/views/admin-settings-logs-view-import.php
@@ -23 +23 @@
+					// FIX: esc_html( $previous_instance )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' <a href="' . esc_url(admin_url( 'admin.php?page=houzez-property-feed-import&tab=logs&action=view&log_id=' . (int)$previous_instance . ( isset($_GET['import_id']) ? '&import_id=' . (int)$_GET['import_id'] : '' ) . $extra_query_string )) . '" class="button">Previous Log</a> ';
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-import.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-import.php
+++ b/includes/views/admin-settings-logs-view-import.php
@@ -27 +27 @@
+					// FIX: esc_html( $next_instance )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' <a href="' . esc_url(admin_url( 'admin.php?page=houzez-property-feed-import&tab=logs&action=view&log_id=' . (int)$next_instance . ( isset($_GET['import_id']) ? '&import_id=' . (int)$_GET['import_id'] : '' ) . $extra_query_string)) . '" class="button">Next Log</a> ';
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-import.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-import.php
+++ b/includes/views/admin-settings-logs-view-import.php
@@ -39 +39 @@
+			// FIX: esc_html( $_GET['import_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url(admin_url('admin.php?page=houzez-property-feed-import&tab=logs' . ( isset($_GET['import_id']) ? '&import_id=' . (int)$_GET['import_id'] : '' ) . $extra_query_string )); ?>" class="button">Back To Logs</a>
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-import.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-import.php
+++ b/includes/views/admin-settings-logs-view-import.php
@@ -44 +44 @@
+					// FIX: esc_html( $previous_instance )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' <a href="' . esc_url(admin_url( 'admin.php?page=houzez-property-feed-import&tab=logs&action=view&log_id=' . (int)$previous_instance . ( isset($_GET['import_id']) ? '&import_id=' . (int)$_GET['import_id'] : '' ) . $extra_query_string )) . '" class="button">Previous Log</a> ';
```

### ⚫ XSS — `includes/views/admin-settings-logs-view-import.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-settings-logs-view-import.php
+++ b/includes/views/admin-settings-logs-view-import.php
@@ -48 +48 @@
+					// FIX: esc_html( $next_instance )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' <a href="' . esc_url(admin_url( 'admin.php?page=houzez-property-feed-import&tab=logs&action=view&log_id=' . (int)$next_instance . ( isset($_GET['import_id']) ? '&import_id=' . (int)$_GET['import_id'] : '' ) . $extra_query_string )) . '" class="button">Next Log</a> ';
```

---

```
======================================
Round Summary

Target:          houzez-property-feed
Version:         2.5.49
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 34
Root Cause:      $last_body_dump     = print_r( $result, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
