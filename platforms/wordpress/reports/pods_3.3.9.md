# Vulnerability Scan Report — `pods` v3.3.9

- Generated: 2026-07-24 14:15:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1ba571ed98d0c4da8764b64821f5cf90ab4ab1ee439838a33c6e3010472ce09e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 LFI — `components/Migrate-Packages/Migrate-Packages.php:109` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/components/Migrate-Packages/Migrate-Packages.php
+++ b/components/Migrate-Packages/Migrate-Packages.php
@@ -109 +109 @@
+					// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 					$data = file_get_contents( $file['tmp_name'] );
```

### 🟢 XSS — `classes/PodsAdmin.php:4242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/PodsAdmin.php
+++ b/classes/PodsAdmin.php
@@ -4242 +4242 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟢 XSS — `classes/PodsComponents.php:814` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/PodsComponents.php
+++ b/classes/PodsComponents.php
@@ -814 +814 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🔵 RCE — `classes/PodsAdmin.php:4222` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/PodsAdmin.php
+++ b/classes/PodsAdmin.php
@@ -4222 +4222 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $output ) + allowlist
 			$output = call_user_func( [ $api, $method->name ], $params );
```

### 🔵 RCE — `classes/PodsComponents.php:803` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/PodsComponents.php
+++ b/classes/PodsComponents.php
@@ -803 +803 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $output ) + allowlist
 			$output = call_user_func( array( $this, 'admin_ajax_' . $method ), $component, $params );
```

### 🔵 RCE — `classes/PodsComponents.php:809` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/PodsComponents.php
+++ b/classes/PodsComponents.php
@@ -809 +809 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $output ) + allowlist
 			$output = call_user_func( array( $this->components[ $component ]['object'], 'ajax_' . $method ), $params );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Pods/Wisdom_Tracker.php:120` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:goodbye_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax goodbye_form_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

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

### ⚫ XSS — `includes/general.php:2812` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/general.php
+++ b/includes/general.php
@@ -2812 +2812 @@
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

### ⚫ XSS — `ui/front/form.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/front/form.php
+++ b/ui/front/form.php
@@ -113 +113 @@
+	// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 	data-pods-item-id="<?php echo esc_attr( $id ); ?>"
```

---

```
======================================
Round Summary

Target:          pods
Version:         3.3.9
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 6
Root Cause:      $data = file_get_contents( $file['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
