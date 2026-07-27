# Vulnerability Scan Report — `beaver-builder-lite-version` v2.10.2.2

- Generated: 2026-07-26 23:53:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `89429e1f301cd1181e088be63064508cfa9506a3a3461f66dade39d77580e470`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `extensions/fl-builder-seo-plugins/classes/class-fl-builder-seo-plugins.php:148` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/extensions/fl-builder-seo-plugins/classes/class-fl-builder-seo-plugins.php
+++ b/extensions/fl-builder-seo-plugins/classes/class-fl-builder-seo-plugins.php
@@ -148 +148 @@
+		// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 		echo do_shortcode( "[fl_builder_insert_layout id=$id]" );
```

### 🟡 XSS — `classes/class-fl-builder-ajax.php:261` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-ajax.php
+++ b/classes/class-fl-builder-ajax.php
@@ -261 +261 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo FLBuilderUtils::json_encode( $result );
```

### 🟢 PATH_TRAVERSAL — `modules/photo/photo.php:512` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/photo/photo.php
+++ b/modules/photo/photo.php
@@ -512 +512 @@
+// FIX: sanitize_file_name( basename( $cache_dir['path'] ) ) + base-dir containment check
 fl_builder_filesystem()->unlink( $cache_dir['path'] . $oldfile );
```

### 🔵 LFI — `classes/class-fl-builder-admin-settings.php:742` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-admin-settings.php
+++ b/classes/class-fl-builder-admin-settings.php
@@ -742 +742 @@
+					// FIX: use an allowlist; validate_file($css) and restrict to a known base dir
 					$css     = str_replace( $search, $replace, fl_builder_filesystem()->file_get_contents( $check_path . 'css/all.min.css' ) );
```

### 🔵 PATH_TRAVERSAL — `classes/class-fl-builder-admin-settings.php:743` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_put_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-admin-settings.php
+++ b/classes/class-fl-builder-admin-settings.php
@@ -743 +743 @@
+					// FIX: sanitize_file_name( basename( $check_path ) ) + base-dir containment check
 					fl_builder_filesystem()->file_put_contents( $check_path . 'css/all.min.css', $css );
```

### 🔵 RCE — `classes/class-fl-builder-ajax.php:240` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-ajax.php
+++ b/classes/class-fl-builder-ajax.php
@@ -240 +240 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 		$result = apply_filters( 'fl_ajax_' . $action['action'], call_user_func_array( $action['method'], $args ), $keys_args );
```

### 🔵 LFI — `classes/class-fl-builder-global-import-export.php:98` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-global-import-export.php
+++ b/classes/class-fl-builder-global-import-export.php
@@ -98 +98 @@
+			// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 			$data = file_get_contents( $path );
```

### ⚪ RCE — `classes/class-fl-builder-auto-suggest.php:72` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-auto-suggest.php
+++ b/classes/class-fl-builder-auto-suggest.php
@@ -72 +72 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 					$data = call_user_func_array( $action . '_value', array( $value, $data ) );
```

### ⚪ DESERIALIZE — `classes/class-fl-builder-model.php:6787` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-model.php
+++ b/classes/class-fl-builder-model.php
@@ -6787 +6787 @@
+		// FIX: json_decode($data[ $new_node_id ]) OR unserialize($data[ $new_node_id ], ['allowed_classes' => false])
 		$data[ $new_node_id ]       = unserialize( serialize( $data[ $node_id ] ) ); // Deep clone
```

### ⚪ RCE — `classes/class-fl-builder.php:728` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder.php
+++ b/classes/class-fl-builder.php
@@ -728 +728 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $type ) + allowlist
 				call_user_func_array( array( 'FLBuilder', 'render_' . $type ), array( $global ) );
```

### ⚪ LFI — `classes/class-fl-builder.php:3008` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder.php
+++ b/classes/class-fl-builder.php
@@ -3008 +3008 @@
+			// FIX: use an allowlist; validate_file($module) and restrict to a known base dir
 			include apply_filters( 'fl_builder_render_module_html', $module->path( 'includes/frontend.php' ), $type, $settings, $module );
```

### ⚪ XSS — `classes/class-fl-builder.php:3013` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder.php
+++ b/classes/class-fl-builder.php
@@ -3013 +3013 @@
+		// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 		echo apply_filters( 'fl_builder_render_module_html_content', $content, $type, $settings, $module );
```

## Cross-verified false positives

### ⚫ SSRF — `classes/class-fl-builder-admin-settings.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-admin-settings.php
+++ b/classes/class-fl-builder-admin-settings.php
@@ -88 +88 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );
```

### ⚫ DESERIALIZE — `classes/class-fl-builder-global-import-export.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches maybe_unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-global-import-export.php
+++ b/classes/class-fl-builder-global-import-export.php
@@ -108 +108 @@
+			// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 			$data = maybe_unserialize( $data );
```

### ⚫ XSS — `classes/class-fl-builder.php:3176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder.php
+++ b/classes/class-fl-builder.php
@@ -3176 +3176 @@
+			// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 			printf( "\n/* Critical Error!! Class for %s with ID %s not found. */\n", $type, $id );
```

### ⚫ SQLI — `classes/class-fl-builder-auto-suggest.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-auto-suggest.php
+++ b/classes/class-fl-builder-auto-suggest.php
@@ -248 +248 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $users )   /* never interpolate raw */
 		$users = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->users} WHERE user_login LIKE %s", '%' . $like . '%' ) );
```

### ⚫ SQLI — `classes/class-fl-builder-auto-suggest.php:322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-fl-builder-auto-suggest.php
+++ b/classes/class-fl-builder-auto-suggest.php
@@ -322 +322 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $posts )   /* never interpolate raw */
 		$posts = $wpdb->get_results( $wpdb->prepare( $query, '%' . esc_sql( $like ) . '%' ) );
```

---

```
======================================
Round Summary

Target:          beaver-builder-lite-version
Version:         2.10.2.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 5
Root Cause:      echo do_shortcode( "[fl_builder_insert_layout id=$id]" );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
