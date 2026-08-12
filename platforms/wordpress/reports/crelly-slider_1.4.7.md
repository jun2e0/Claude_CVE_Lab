# Vulnerability Scan Report — `crelly-slider` v1.4.7

- Generated: 2026-08-12 02:05:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce19f5d43be2ab57400163897a3841eecfdceb5bb46af1f6173ba09f3891fbd0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟢 XSS — `wordpress/ajax.php:141` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -141 +141 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 if(is_array($output)) print_r($output);
```

### 🟢 CONTENT_DELETE — `wordpress/helpers.php:58` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $sliderID)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/wordpress/helpers.php
+++ b/wordpress/helpers.php
@@ -58 +58 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 return $wpdb->delete( $wpdb->prefix . 'crellyslider_nonces', array( 'slider_id' => $sliderID ), array( '%d' ) );
```

### 🔵 CONTENT_DELETE — `wordpress/ajax.php:369` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wpdb_delete, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -369 +369 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$output = $wpdb->delete($wpdb->prefix . 'crellyslider_elements', array('slider_parent' => esc_sql($options['slider_parent'])), array('%d'));
```

### 🔵 CONTENT_DELETE — `wordpress/ajax.php:459` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wpdb_delete, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -459 +459 @@
+	// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 	$output = $wpdb->delete($table_name, array('id' => esc_sql($options['id'])), array('%d'));
```

### 🔵 CONTENT_DELETE — `wordpress/ajax.php:466` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wpdb_delete, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -466 +466 @@
+	// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 	$output = $wpdb->delete($table_name, array('slider_parent' => esc_sql($options['id'])), array('%d'));
```

### 🔵 CONTENT_DELETE — `wordpress/ajax.php:473` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wpdb_delete, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -473 +473 @@
+	// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 	$output = $wpdb->delete($table_name, array('slider_parent' => esc_sql($options['id'])), array('%d'));
```

## Cross-verified false positives

### ⚫ SQLI — `wordpress/ajax.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -285 +285 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $latestID )   /* never interpolate raw */
 	$latestID = $wpdb->get_results($wpdb->prepare('SELECT id FROM ' . $wpdb->prefix . 'crellyslider_slides WHERE slider_parent = %d ORDER BY id DESC LIMIT 0, 1', esc_sql($options['slider_parent'])), ARRAY_A);
```

### ⚫ SQLI — `wordpress/ajax.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -309 +309 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $output )   /* never interpolate raw */
 			$output = $wpdb->query($wpdb->prepare('DELETE FROM ' . $wpdb->prefix . 'crellyslider_slides WHERE slider_parent = %d AND id <= %d', esc_sql($options['slider_parent']), $latestID));
```

### ⚫ SQLI — `wordpress/ajax.php:315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -315 +315 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare('DELETE FROM ' . $wpdb->prefix . 'crellyslider_slides WHERE slider_parent = %d AND id > %d', esc_sql($options['slider_parent']), $latestID));
```

### ⚫ SQLI — `wordpress/ajax.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -381 +381 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $latestID )   /* never interpolate raw */
 		$latestID = $wpdb->get_results($wpdb->prepare('SELECT id FROM ' . $wpdb->prefix . 'crellyslider_elements WHERE slider_parent = %d ORDER BY id DESC LIMIT 0, 1', esc_sql($options['slider_parent'])), ARRAY_A);
```

### ⚫ SQLI — `wordpress/ajax.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -396 +396 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $output )   /* never interpolate raw */
 				$output = $wpdb->query($wpdb->prepare('DELETE FROM ' . $wpdb->prefix . 'crellyslider_elements WHERE slider_parent = %d AND id <= %d', esc_sql($options['slider_parent']), $latestID));
```

### ⚫ SQLI — `wordpress/ajax.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -407 +407 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare('DELETE FROM ' . $wpdb->prefix . 'crellyslider_elements WHERE slider_parent = %d AND id > %d', esc_sql($options['slider_parent']), $latestID));
```

### ⚫ SQLI — `wordpress/ajax.php:621` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -621 +621 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $sliders )   /* never interpolate raw */
 	$sliders = $wpdb->get_results($wpdb->prepare('SELECT * FROM ' . $wpdb->prefix . 'crellyslider_sliders WHERE id = %d', esc_sql($options['id'])), ARRAY_A);
```

### ⚫ SQLI — `wordpress/ajax.php:641` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -641 +641 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $slides )   /* never interpolate raw */
 	$slides = $wpdb->get_results($wpdb->prepare('SELECT * FROM ' . $wpdb->prefix . 'crellyslider_slides WHERE slider_parent = %d ORDER BY position', esc_sql($options['id'])), ARRAY_A);
```

### ⚫ SQLI — `wordpress/ajax.php:663` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress/ajax.php
+++ b/wordpress/ajax.php
@@ -663 +663 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $elements )   /* never interpolate raw */
 	$elements = $wpdb->get_results($wpdb->prepare('SELECT * FROM ' . $wpdb->prefix . 'crellyslider_elements WHERE slider_parent = %d', esc_sql($options['id'])), ARRAY_A);
```

---

```
======================================
Round Summary

Target:          crelly-slider
Version:         1.4.7
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 9
Root Cause:      if(is_array($output)) print_r($output);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
