# Vulnerability Scan Report — `formcraft-form-builder` v1.2.11

- Generated: 2026-10-07 22:33:41Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0eaee9e53ac7e836e6748a00f5bf0afc4844fe54982661a568ce6f84385c23cf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 16 |

## Findings (candidates / confirmed)

### 🔵 CONTENT_DELETE — `formcraft-main.php:493` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -493 +493 @@
+			// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 			$done = $wpdb->delete( $submissions_table, array('id'=>$value) );
```

### 🔵 XSS — `formcraft-main.php:519` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -519 +519 @@
+		// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 		if ( !ctype_digit($form) ) { die(); }
```

### 🔵 CONTENT_DELETE — `formcraft-main.php:520` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wpdb_delete, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -520 +520 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$deleted = $wpdb->delete( $forms_table, array('id'=>$form) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `formcraft-main.php:610` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:formcraft_basic_form_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. unauth-ajax handler formcraft_basic_form_submit() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['formcraft'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `formcraft-main.php:609` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:formcraft_basic_form_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax formcraft_basic_form_submit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `formcraft-main.php:615` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler formcraft_basic_form_submit is [PUBLIC | HIGH] with guard=formcraft and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `formcraft-main.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -68 +68 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $qry )   /* never interpolate raw */
 				$qry = $wpdb->get_var( $wpdb->prepare("SELECT html FROM $forms_table WHERE id=%d", $form_id) );
```

### ⚫ SQLI — `formcraft-main.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -106 +106 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $qry )   /* never interpolate raw */
 		$qry = $wpdb->get_var( $wpdb->prepare("SELECT name FROM $forms_table WHERE id=%d", $form_id) );
```

### ⚫ SQLI — `formcraft-main.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -126 +126 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $qry )   /* never interpolate raw */
 		$qry = $wpdb->get_var( $wpdb->prepare("SELECT meta_builder FROM $forms_table WHERE id=%d", $form_id) );
```

### ⚫ SQLI — `formcraft-main.php:253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -253 +253 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $qry )   /* never interpolate raw */
 		$qry = $wpdb->get_var( $wpdb->prepare("SELECT name FROM $forms_table WHERE id=%d", $form_id) );
```

### ⚫ SQLI — `formcraft-main.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -270 +270 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 			$data = $wpdb->get_row( $wpdb->prepare("SELECT * FROM $forms_table WHERE id=%d", $form_id), ARRAY_A );
```

### ⚫ SQLI — `formcraft-main.php:364` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -364 +364 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $html )   /* never interpolate raw */
 		$html = $wpdb->get_var( $wpdb->prepare("SELECT html FROM $forms_table WHERE id=%d", $form_id) );
```

### ⚫ SQLI — `formcraft-main.php:473` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -473 +473 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $builder )   /* never interpolate raw */
 			$builder = $wpdb->get_var( $wpdb->prepare("SELECT builder FROM $forms_table, WHERE id=%d", $form_id) );
```

### ⚫ XSS — `formcraft-main.php:474` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -474 +474 @@
+			// FIX: esc_html( $builder )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_textarea($builder);
```

### ⚫ XSS — `formcraft-main.php:523` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -523 +523 @@
+			// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 			echo json_encode(array('success'=>__('Form deleted','formcraft_basic'), 'form_id'=>$form));
```

### ⚫ SQLI — `formcraft-main.php:558` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -558 +558 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $submissions )   /* never interpolate raw */
 			$submissions = $wpdb->get_results( $wpdb->prepare("SELECT id,form,form_name,created FROM $submissions_table WHERE form = %d ORDER BY created DESC LIMIT %d, %d", $form, $from, $to), ARRAY_A );
```

### ⚫ SQLI — `formcraft-main.php:560` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -560 +560 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $total )   /* never interpolate raw */
 			$total = $wpdb->get_var( $wpdb->prepare("SELECT COUNT(*) FROM $submissions_table WHERE form = %d", $form) );
```

### ⚫ SQLI — `formcraft-main.php:595` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -595 +595 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $submission )   /* never interpolate raw */
 		$submission = $wpdb->get_results( $wpdb->prepare("SELECT id,form,form_name,content FROM $submissions_table WHERE id = %d", $id), ARRAY_A );
```

### ⚫ SQLI — `formcraft-main.php:630` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -630 +630 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $meta )   /* never interpolate raw */
 		$meta = $wpdb->get_var( $wpdb->prepare("SELECT meta_builder FROM $forms_table WHERE id=%d", $id) );
```

### ⚫ SQLI — `formcraft-main.php:754` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -754 +754 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			'form_name' => $wpdb->get_var( $wpdb->prepare("SELECT name FROM $forms_table WHERE id=%d", $id) ),
```

### ⚫ XSS — `formcraft-main.php:884` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -884 +884 @@
+					// FIX: esc_html( $file['error'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo json_encode(array('failed'=> __('Failed','formcraft_basic'), 'debug' => $file['error'] ));
```

### ⚫ XSS — `formcraft-main.php:889` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/formcraft-main.php
+++ b/formcraft-main.php
@@ -889 +889 @@
+					// FIX: esc_html( $file['name'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo json_encode(array('success'=> urlencode($file['name'])));
```

---

```
======================================
Round Summary

Target:          formcraft-form-builder
Version:         1.2.11
Finding:         content_delete via wpdb_delete
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 16
Root Cause:      $done = $wpdb->delete( $submissions_table, array('id'=>$value) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
