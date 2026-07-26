# Vulnerability Scan Report — `woostify-sites-library` v1.6.2

- Generated: 2026-07-26 14:08:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `535289f150353e3e7fa68de02c92af66aa5a45618832b46dcb6e2c050a3a1673`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 18 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/class-admin.php:108` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin.php
+++ b/includes/admin/class-admin.php
@@ -108 +108 @@
+// FIX: esc_html( $demo['import_file_name'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo sprintf( __( 'Preview "%s" Site', 'woostify-sites-library' ), $demo['import_file_name']); ?>
```

### 🟠 SSRF — `includes/class-woostify-sites-elementor.php:665` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -665 +665 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, [ 'timeout' => 20 ] );
```

### 🟡 XSS — `appsero/client/src/License.php:784` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/appsero/client/src/License.php
+++ b/appsero/client/src/License.php
@@ -784 +784 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'appsero_client_license_form_action', $url );
```

### 🟢 DESERIALIZE — `includes/class-woostify-sites-elementor.php:430` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -430 +430 @@
+// FIX: json_decode($usermeta) OR unserialize($usermeta, ['allowed_classes' => false])
 $usermeta    = unserialize( $usermeta[0] ); //phpcs:ignore
```

### 🔵 XSS — `class-woostify-sites.php:1676` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-woostify-sites.php
+++ b/class-woostify-sites.php
@@ -1676 +1676 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<?php echo $this->get_import_steps_html( $import_info ); ?>
```

### 🔵 RCE — `class-woostify-sites.php:2336` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-woostify-sites.php
+++ b/class-woostify-sites.php
@@ -2336 +2336 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $logs ) + allowlist
 				$logs = call_user_func( $this_content['install_callback'], $this_content['data'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woostify-sites-elementor.php:208` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woostify_modal_template`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler modal_template() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['woostify_nonce_field'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woostify-sites-elementor.php:215` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woostify_select_demo_type`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'woostify_select_demo_type' -> select_demo_type() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woostify-sites-elementor.php:217` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woostify_list_child_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'woostify_list_child_page' -> list_child_page() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woostify-sites-elementor.php:219` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woostify_wishlist_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'woostify_wishlist_template' -> favorite_template() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woostify-sites-elementor.php:222` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woostify_list_favorite`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'woostify_list_favorite' -> list_favorite() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/class-woostify-sites-elementor.php:1431` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1431 +1431 @@
+// FIX: json_decode($usermeta) OR unserialize($usermeta, ['allowed_classes' => false])
 $usermeta    = unserialize( $usermeta[0] ); //phpcs:ignore
```

### ⚫ DESERIALIZE — `includes/class-woostify-sites-elementor.php:1577` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1577 +1577 @@
+// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 $meta_value = unserialize( $usermeta[0] );
```

### ⚫ DESERIALIZE — `includes/class-woostify-sites-elementor.php:1599` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1599 +1599 @@
+// FIX: json_decode($usermeta) OR unserialize($usermeta, ['allowed_classes' => false])
 $usermeta  = unserialize( $usermeta[0] );
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:517` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -517 +517 @@
+									// FIX: esc_html( $template_type )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="checkbox" name="favorite" value="<?php echo $template_type . '-' . $demo['id']; ?>" class="woostify-favorite-template-input" <?php echo esc_attr( $checked ); ?>>
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:1464` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1464 +1464 @@
+							// FIX: esc_html( $template_type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="checkbox" name="favorite" value="<?php echo $template_type . '-' . $demo['id']; ?>" class="woostify-favorite-template-input">
```

### ⚫ XSS — `includes/admin/class-admin.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin.php
+++ b/includes/admin/class-admin.php
@@ -63 +63 @@
+		// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="demo-template-infomation demo-template-<?php echo esc_attr( $id ); ?>">
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -503 +503 @@
+						// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="<?php echo esc_attr( $class ); ?>" data-id="<?php echo esc_attr( $demo['id'] ); ?>" data-type="<?php echo esc_attr( $template_type ); ?>">
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -507 +507 @@
+									// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 									<div class="elementor-template-library-template-preview <?php echo esc_attr( $type ); ?>">
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:598` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -598 +598 @@
+						// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" id="woostify-demo-type" value="<?php echo esc_attr( $type ); ?>">
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:599` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -599 +599 @@
+						// FIX: esc_html( $page_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" id="woostify-demo-page" value="<?php echo esc_attr( $page_id ); ?>">
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:1452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1452 +1452 @@
+				// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="<?php echo esc_attr( $class ); ?>" data-id="<?php echo esc_attr( $demo['id'] ); ?>" data-type="<?php echo esc_attr( $template_type ); ?>">
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:1531` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1531 +1531 @@
+						// FIX: esc_html( $is_pro )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="woostify-tempalte-item template-builder-elementor elementor-template-library-template-page elementor-template-library-template-remote <?php echo esc_attr( $is_pro ); ?>" data-page="<?php echo esc_attr( $page['id'] ); ?>" data-id="<?php echo esc_attr( $id ); ?>" data-type="<?php echo esc_attr( $type ); ?>">
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:1534` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1534 +1534 @@
+									// FIX: esc_html( $page['preview'] )   /* or esc_attr / wp_kses_post depending on context */
 									<img src="<?php echo esc_url( $page['preview'] ); ?>" alt="<?php echo esc_attr( $demo['import_file_name'] ); ?>">
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:1541` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1541 +1541 @@
+								// FIX: esc_html( $page['title'] )   /* or esc_attr / wp_kses_post depending on context */
 								<span class="theme-name"><?php echo esc_html( $page['title'] ); ?></span>
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:1689` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1689 +1689 @@
+											// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 											<h5 class="type-title"><?php echo esc_html( $type ); ?></h5>
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:1702` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1702 +1702 @@
+												// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 												<div class="<?php echo esc_attr( $class ); ?>" data-id="<?php echo esc_attr( $demo['id'] ); ?>" data-type="<?php echo esc_attr( $type ); ?>">
```

### ⚫ XSS — `includes/class-woostify-sites-elementor.php:1706` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woostify-sites-elementor.php
+++ b/includes/class-woostify-sites-elementor.php
@@ -1706 +1706 @@
+															// FIX: esc_html( $demo_type )   /* or esc_attr / wp_kses_post depending on context */
 															<div class="elementor-template-library-template-preview <?php echo esc_attr( $demo_type ); ?>">
```

### ⚫ XSS — `includes/ctf7/class-import-export.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ctf7/class-import-export.php
+++ b/includes/ctf7/class-import-export.php
@@ -206 +206 @@
+					// FIX: esc_html( $_REQUEST['wpcf7_woostify_export'] )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo sprintf( esc_html__( 'Price of %s products has been changed.', 'woostify-sites-library' ), intval( $_REQUEST['wpcf7_woostify_export'] ) ); //phpcs:ignore ?>
```

---

```
======================================
Round Summary

Target:          woostify-sites-library
Version:         1.6.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 18
Root Cause:      <?php echo sprintf( __( 'Preview "%s" Site', 'woostify-sites-library' ), $demo['
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
