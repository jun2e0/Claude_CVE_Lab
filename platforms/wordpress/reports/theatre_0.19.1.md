# Vulnerability Scan Report — `theatre` v0.19.1

- Generated: 2026-08-22 18:12:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `83003cba3e25006c65a559d798368e7c4d2c5ce760fa3c2c18782b82876388a9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `functions/wpt_event_editor.php:137` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -137 +137 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_listing_html( $production->ID );
```

### 🟠 XSS — `functions/wpt_event_editor.php:159` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -159 +159 @@
+				// FIX: esc_html( $defaults[ 'datetime_format' ] )   /* or esc_attr / wp_kses_post depending on context */
 				echo date_i18n( $defaults[ 'datetime_format' ], $end_date );
```

### 🟠 XSS — `functions/wpt_event_editor.php:164` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -164 +164 @@
+		// FIX: esc_html( $defaults[ 'datetime_format' ] )   /* or esc_attr / wp_kses_post depending on context */
 		echo date_i18n( $defaults[ 'datetime_format' ], $event_date + $defaults[ 'duration' ] );
```

### 🟠 XSS — `functions/wpt_productions_list_table.php:71` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/wpt_productions_list_table.php
+++ b/functions/wpt_productions_list_table.php
@@ -71 +71 @@
-				?><option value="<?php echo $key; ?>" <?php selected( $date, $key, true );?>><?php 
+				// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
+				?><option value="<?php echo $key; ?>" <?php selected( $date, $key, true );?>><?php
```

### 🟡 SSRF — `functions/extensions/EDD_SL_Plugin_Updater.php:418` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/extensions/EDD_SL_Plugin_Updater.php
+++ b/functions/extensions/EDD_SL_Plugin_Updater.php
@@ -418 +418 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `functions/extensions/EDD_SL_Plugin_Updater.php:426` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/extensions/EDD_SL_Plugin_Updater.php
+++ b/functions/extensions/EDD_SL_Plugin_Updater.php
@@ -426 +426 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `functions/extensions/EDD_SL_Plugin_Updater.php:442` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/extensions/EDD_SL_Plugin_Updater.php
+++ b/functions/extensions/EDD_SL_Plugin_Updater.php
@@ -442 +442 @@
+// FIX: esc_html( $version_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:#fff;padding:10px;">' . $version_info->sections['changelog'] . '</div>';
```

### 🟡 XSS — `functions/jeero/class-theater-jeero-suggest.php:160` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/jeero/class-theater-jeero-suggest.php
+++ b/functions/jeero/class-theater-jeero-suggest.php
@@ -160 +160 @@
+// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 ?><img src="<?php echo $body->logo; ?>"> <?php
```

### 🟢 OPEN_REDIRECT — `functions/wpt_frontend.php:713` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/functions/wpt_frontend.php
+++ b/functions/wpt_frontend.php
@@ -713 +713 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $tickets_url_iframe, home_url() ) )
 wp_redirect( $tickets_url_iframe, 301 );
```

### 🔵 XSS — `functions/wpt_event_editor.php:106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -106 +106 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo $this->get_listing_html( $production_id );
```

### 🔵 CONTENT_DELETE — `functions/wpt_event_editor.php:136` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_post, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -136 +136 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		wp_delete_post( $event_id, true );
```

### 🔵 XSS — `functions/wpt_event_editor.php:179` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -179 +179 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->get_form_html( $production_id );
```

### ⚪ OPTIONS_WRITE — `functions/extensions/EDD_SL_Plugin_Updater.php:475` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/extensions/EDD_SL_Plugin_Updater.php
+++ b/functions/extensions/EDD_SL_Plugin_Updater.php
@@ -475 +475 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $cache_key, $data );
```

### ⚪ RCE — `functions/wpt_event_editor.php:246` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -246 +246 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 			$value = call_user_func_array( $field['get']['callback'], array( $field, $event_id ) );
```

### ⚪ RCE — `functions/wpt_event_editor.php:499` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -499 +499 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $html ) + allowlist
 			$html .= call_user_func_array( $field['edit']['callback'], array( $field, $event_id ) );
```

### ⚪ XSS — `functions/wpt_event_editor.php:835` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -835 +835 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					<td><?php echo $this->get_control_html( $field, $event_id ); ?></td>
```

### ⚪ RCE — `functions/wpt_event_editor.php:1040` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_event_editor.php
+++ b/functions/wpt_event_editor.php
@@ -1040 +1040 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['save'] ) + allowlist
 			call_user_func_array( $field['save']['callback'], array( $field, $event_id, $data ) );
```

### ⚪ XSS — `functions/wpt_productions_list_table.php:350` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_productions_list_table.php
+++ b/functions/wpt_productions_list_table.php
@@ -350 +350 @@
+						// FIX: esc_html( $num_posts )   /* or esc_attr / wp_kses_post depending on context */
 						?><span class="count"> (<?php echo $num_posts->{$key};?>)</span>
```

## Cross-verified false positives

### ⚫ XSS — `functions/wpt_productions_admin.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_productions_admin.php
+++ b/functions/wpt_productions_admin.php
@@ -282 +282 @@
+			// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( __( 'Search results for &#8220;%s&#8221;' ),sanitize_text_field( $_REQUEST['s'] ) );
```

### ⚫ XSS — `functions/wpt_productions_list_table.php:333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_productions_list_table.php
+++ b/functions/wpt_productions_list_table.php
@@ -333 +333 @@
+		// FIX: esc_html( $view_url )   /* or esc_attr / wp_kses_post depending on context */
 		?><a href="<?php echo esc_url( $view_url );?>" <?php if ( empty( $_REQUEST['post_status'] ) ) { ?> class="current"<?php } ?>><?php _e( 'All' ); ?></a><?php
```

### ⚫ XSS — `functions/wpt_productions_list_table.php:349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/wpt_productions_list_table.php
+++ b/functions/wpt_productions_list_table.php
@@ -349 +349 @@
+				// FIX: esc_html( $view_url )   /* or esc_attr / wp_kses_post depending on context */
 				?><a href="<?php echo esc_url( $view_url );?>" <?php if ( ! empty( $_REQUEST['post_status'] ) && $key == $_REQUEST['post_status'] ) { ?> class="current"<?php } ?>><?php	echo $val;
```

---

```
======================================
Round Summary

Target:          theatre
Version:         0.19.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      18  FalsePositives(x-verified): 3
Root Cause:      echo $this->get_listing_html( $production->ID );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
