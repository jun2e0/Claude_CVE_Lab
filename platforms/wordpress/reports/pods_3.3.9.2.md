# Vulnerability Scan Report — `pods` v3.3.9.2

- Generated: 2026-09-13 07:50:20Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2e61df4a5210926891c84ef9c85f5721ef3c7b6609ef8a4593eed3a5df675013`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🧭 sweep_review | 2 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 13 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/PodsAdmin.php:4311` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/PodsAdmin.php
+++ b/classes/PodsAdmin.php
@@ -4311 +4311 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟠 XSS — `classes/PodsComponents.php:817` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/PodsComponents.php
+++ b/classes/PodsComponents.php
@@ -817 +817 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟠 LFI — `components/Migrate-Packages/Migrate-Packages.php:104` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/components/Migrate-Packages/Migrate-Packages.php
+++ b/components/Migrate-Packages/Migrate-Packages.php
@@ -104 +104 @@
+					// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 					$data = file_get_contents( $file['tmp_name'] );
```

### 🟡 FILE_UPLOAD — `classes/fields/file.php:1340` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/fields/file.php
+++ b/classes/fields/file.php
@@ -1340 +1340 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_upload( 'Filedata', $parent_post_id );
```

### 🔵 RCE — `classes/PodsAdmin.php:4291` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/PodsAdmin.php
+++ b/classes/PodsAdmin.php
@@ -4291 +4291 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $output ) + allowlist
 			$output = call_user_func( [ $api, $method->name ], $params );
```

### 🔵 RCE — `classes/PodsComponents.php:806` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/PodsComponents.php
+++ b/classes/PodsComponents.php
@@ -806 +806 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $output ) + allowlist
 			$output = call_user_func( array( $this, 'admin_ajax_' . $method ), $component, $params );
```

### 🔵 RCE — `classes/PodsComponents.php:812` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/PodsComponents.php
+++ b/classes/PodsComponents.php
@@ -812 +812 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $output ) + allowlist
 			$output = call_user_func( array( $this->components[ $component ]['object'], 'ajax_' . $method ), $params );
```

### 🔶 XSS — `classes/PodsForm.php:309` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,AJAX-AUTH,AJAX-NOPRIV,FRONTEND,SHORTCODE, key=name)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_pods_admin -> admin_ajax`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_pods_admin reaches admin_ajax() with NO authorization guard, and that path touches pods_error() -> pods_v() -> pods_access_bleep_data() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_pods_relationship -> admin_ajax_relationship`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_pods_relationship reaches admin_ajax_relationship() with NO authorization guard, and that path touches pods_v() -> pods_access_bleep_data() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `deprecated/classes/Pods.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/deprecated/classes/Pods.php
+++ b/deprecated/classes/Pods.php
@@ -303 +303 @@
+			// FIX: esc_html( $pod )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" class="form txt token" value="<?php echo esc_attr( pods_generate_key( $pod, $uri_hash, $public_fields, 1 ) ); ?>" />
```

### ⚫ XSS — `deprecated/classes/Pods.php:304` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/deprecated/classes/Pods.php
+++ b/deprecated/classes/Pods.php
@@ -304 +304 @@
+			// FIX: esc_html( $uri_hash )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" class="form txt uri_hash" value="<?php echo esc_attr( $uri_hash ); ?>" />
```

### ⚫ XSS — `deprecated/list_filters.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/deprecated/list_filters.php
+++ b/deprecated/list_filters.php
@@ -111 +111 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" class="pod_search" name="<?php echo esc_attr( $this->search_var ); ?>" value="<?php echo esc_attr( $search ); ?>" />
```

### ⚫ XSS — `includes/general.php:2827` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/general.php
+++ b/includes/general.php
@@ -2827 +2827 @@
+		// FIX: esc_html( $location )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<script type="text/javascript">document.location = ' . json_encode( $location ) . ';</script>';
```

### ⚫ XSS — `ui/fields/attachment.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/fields/attachment.php
+++ b/ui/fields/attachment.php
@@ -127 +127 @@
+	// FIX: esc_html( $the_post_id )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="button pods-file-add pods-media-add" href="<?php echo esc_url( admin_url( 'media-upload.php?inlineId=pods_media_attachment' . $the_post_id . '&tab=' . $tab . '&TB_iframe=1&width=640&height=1500&pods_pod=' . $pod->pod . '&pods_pod_id=' . $pod->pod . '&pods_field=' . $options['name'] . '&pods_field_id=' . $options['id'] . '&pods_uri_hash=' . $uri_hash . '&pods_field_nonce=' . $field_nonce ) ); ?>"><?php echo esc_html( pods_v( $form_field_type . '_add_button', $options, __( 'Add File', 'pods' ) ) ); ?></a>
```

### ⚫ XSS — `ui/front/form.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/front/form.php
+++ b/ui/front/form.php
@@ -104 +104 @@
+	// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 	data-pods-item-id="<?php echo esc_attr( $id ); ?>"
```

---

```
======================================
Round Summary

Target:          pods
Version:         3.3.9.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 6
Root Cause:      echo $output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
