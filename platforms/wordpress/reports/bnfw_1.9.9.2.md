# Vulnerability Scan Report — `bnfw` v1.9.9.2

- Generated: 2026-09-03 04:58:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6b597a60709638889398878fe6c8316ac1ac15441f2748d813461d59f8697637`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 20 |

> Knowledge base has 26 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/libraries/class-edd-sl-plugin-updater.php:592` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/class-edd-sl-plugin-updater.php
+++ b/includes/libraries/class-edd-sl-plugin-updater.php
@@ -592 +592 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post(
```

### 🟡 DESERIALIZE — `includes/libraries/class-edd-sl-plugin-updater.php:606` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/class-edd-sl-plugin-updater.php
+++ b/includes/libraries/class-edd-sl-plugin-updater.php
@@ -606 +606 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 SSRF — `includes/license/class-bnfw-license.php:221` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/license/class-bnfw-license.php
+++ b/includes/license/class-bnfw-license.php
@@ -221 +221 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### ⚪ OPTIONS_WRITE — `includes/libraries/class-edd-sl-plugin-updater.php:678` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/class-edd-sl-plugin-updater.php
+++ b/includes/libraries/class-edd-sl-plugin-updater.php
@@ -678 +678 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $cache_key, $data, 'no' );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-bnfw-notification.php:961` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=users, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/license/class-bnfw-license.php:238` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=_license_active, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:400` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -400 +400 @@
+											// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 											value="new-<?php echo esc_attr( $type ); ?>" <?php selected( 'new-' . $type, $setting['notification'] ); ?>><?php echo esc_html__( 'New ', 'bnfw' ), "'" . esc_html( $label ) . "'", esc_html__( ' Published', 'bnfw' ); ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -402 +402 @@
+											// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 											value="update-<?php echo esc_attr( $type ); ?>" <?php selected( 'update-' . $type, $setting['notification'] ); ?>><?php echo "'" . esc_html( $label ) . "' " . esc_html__( 'Updated', 'bnfw' ); ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:404` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -404 +404 @@
+											// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 											value="pending-<?php echo esc_attr( $type ); ?>" <?php selected( 'pending-' . $type, $setting['notification'] ); ?>><?php echo "'" . esc_html( $label ) . "' ", esc_html__( 'Pending Review', 'bnfw' ); ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:406` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -406 +406 @@
+											// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 											value="private-<?php echo esc_attr( $type ); ?>" <?php selected( 'private-' . $type, $setting['notification'] ); ?>><?php echo esc_html__( 'New Private ', 'bnfw' ), "'" . esc_html( $label ) . "'"; ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -408 +408 @@
+											// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 											value="future-<?php echo esc_attr( $type ); ?>" <?php selected( 'future-' . $type, $setting['notification'] ); ?>><?php echo "'" . esc_html( $label ) . "' ", esc_html__( 'Scheduled', 'bnfw' ); ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -410 +410 @@
+											// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 											value="comment-<?php echo esc_attr( $type ); ?>" <?php selected( 'comment-' . $type, $setting['notification'] ); ?>><?php echo "'" . esc_html( $label ) . "' ", esc_html__( 'New Comment', 'bnfw' ); ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:411` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -411 +411 @@
+										// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 										<option value="moderate-<?php echo esc_attr( $type ); ?>-comment" <?php selected( 'moderate-' . $type . '-comment', $setting['notification'] ); ?>>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -414 +414 @@
+										// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 										<option value="approve-<?php echo esc_attr( $type ); ?>-comment" <?php selected( 'approve-' . $type . '-comment', $setting['notification'] ); ?>>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:418` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -418 +418 @@
+											// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 											value="commentreply-<?php echo esc_attr( $type ); ?>" <?php selected( 'commentreply-' . $type, $setting['notification'] ); ?>><?php echo "'" . esc_html( $label ) . "' ", esc_html__( 'Comment Reply', 'bnfw' ); ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:420` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -420 +420 @@
+											// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 											value="trash-<?php echo esc_attr( $type ); ?>" <?php selected( 'trash-' . $type, $setting['notification'] ); ?>><?php echo "'" . esc_html( $label ) . "' ", esc_html__( 'Post Moved to Trash', 'bnfw' ); ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:448` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -448 +448 @@
+						// FIX: esc_html( $tax_name )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo esc_attr( $tax_name ); ?>" <?php selected( $tax_name, $setting['notification'] ); ?>><?php printf( "%s '%s'", esc_html__( 'New', 'bnfw' ), esc_attr( $tax->labels->name ) ); ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:448` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -448 +448 @@
+						// FIX: esc_html( $tax_name )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo esc_attr( $tax_name ); ?>" <?php selected( $tax_name, $setting['notification'] ); ?>><?php printf( "%s '%s'", esc_html__( 'New', 'bnfw' ), esc_attr( $tax->labels->name ) ); ?></option>
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -513 +513 @@
+						// FIX: esc_html( $setting['from-name'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="from-name" value="<?php echo esc_attr( $setting['from-name'] ); ?>"
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:515` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -515 +515 @@
+						// FIX: esc_html( $setting['from-email'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="from-email" value="<?php echo esc_attr( $setting['from-email'] ); ?>"
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -527 +527 @@
+						// FIX: esc_html( $setting['reply-name'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="reply-name" value="<?php echo esc_attr( $setting['reply-name'] ); ?>"
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -529 +529 @@
+						// FIX: esc_html( $setting['reply-email'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="reply-email" value="<?php echo esc_attr( $setting['reply-email'] ); ?>"
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:655` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -655 +655 @@
+						// FIX: esc_html( $setting['subject'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="subject" id="subject" value="<?php echo esc_attr( $setting['subject'] ); ?>"
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:1234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -1234 +1234 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					echo wp_kses_post( $this->get_notification_name( $setting['notification'] ) );
```

### ⚫ XSS — `includes/admin/class-bnfw-notification.php:1237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-bnfw-notification.php
+++ b/includes/admin/class-bnfw-notification.php
@@ -1237 +1237 @@
+					// FIX: esc_html( $setting['subject'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo wp_kses_post( ! empty( $setting['subject'] ) ? $setting['subject'] : '' );
```

### ⚫ OPTIONS_WRITE — `includes/libraries/class-edd-sl-plugin-updater.php:620` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/class-edd-sl-plugin-updater.php
+++ b/includes/libraries/class-edd-sl-plugin-updater.php
@@ -620 +620 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( md5( 'edd_plugin_' . sanitize_key( $_REQUEST['plugin'] ) . '_' . $this->beta . '_version_info' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

---

```
======================================
Round Summary

Target:          bnfw
Version:         1.9.9.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 20
Root Cause:      $request    = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
