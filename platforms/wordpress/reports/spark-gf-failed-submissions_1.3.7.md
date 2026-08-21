# Vulnerability Scan Report — `spark-gf-failed-submissions` v1.3.7

- Generated: 2026-08-21 02:11:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7e4311c6f12fa245e23cc44adb18c2fcc8e9454a06a55f0966012e16a129a136`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🔵 inconclusive_authgated | 5 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:523` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -523 +523 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-success"><p>'.sprintf(_n('%d record deleted successfully.', '%d records deleted successfully.', $result, 'spark-gf-failed-submissions'), number_format_i18n($result)).'</p></div>';
```

### 🟡 DESERIALIZE — `includes/class-spark-gf-failed-submissions-gfaddon.php:585` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -585 +585 @@
+// FIX: json_decode($field_value) OR unserialize($field_value, ['allowed_classes' => false])
 $field_value = maybe_unserialize($submission_field->submitted_value);
```

### 🟡 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:822` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -822 +822 @@
+// FIX: esc_html( $failed_submission )   /* or esc_attr / wp_kses_post depending on context */
 echo '			<tr class="type-page status-publish hentry iedit author-other level-0" id="lineitem-'.$failed_submission->id.'">'."\n";
```

### 🟡 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:826` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -826 +826 @@
+// FIX: esc_html( $failed_submission )   /* or esc_attr / wp_kses_post depending on context */
 echo '					<input id="cb-select-'.$failed_submission->id.'" type="checkbox" name="sid[]" value="'.$failed_submission->id.'">';
```

### 🟡 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:832` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -832 +832 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '	                        <a href="'.$this->generate_submission_detail_link($failed_submission->id).'">'.__('View').'</a>';
```

### 🟡 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:839` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -839 +839 @@
+// FIX: esc_html( $submission_date )   /* or esc_attr / wp_kses_post depending on context */
 echo '				<td class="date">'.$submission_date.'</td>'."\n";
```

### 🔵 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:713` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -713 +713 @@
+						// FIX: esc_html( $filter_field )   /* or esc_attr / wp_kses_post depending on context */
 						echo '					<option value="id" '.selected('id', $filter_field, false).'>'.__('Submission ID', 'spark-gf-failed-submissions').'</option>'."\n";
```

### 🔵 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:714` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -714 +714 @@
+						// FIX: esc_html( $filter_field )   /* or esc_attr / wp_kses_post depending on context */
 						echo '					<option value="validation_message" '.selected('validation_message', $filter_field, false).'>'.__('Error Message', 'spark-gf-failed-submissions').'</option>'."\n";
```

### 🔵 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:715` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -715 +715 @@
+						// FIX: esc_html( $filter_field )   /* or esc_attr / wp_kses_post depending on context */
 						echo '					<option value="user_ip" '.selected('user_ip', $filter_field, false).'>'.__('IP Address', 'spark-gf-failed-submissions').'</option>'."\n";
```

### 🔵 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:719` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -719 +719 @@
+						// FIX: esc_html( $filter_operator )   /* or esc_attr / wp_kses_post depending on context */
 						echo '					<option value="is" '.selected('is', $filter_operator, false).'>'.__('is', 'spark-gf-failed-submissions').'</option>'."\n";
```

### 🔵 XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:721` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -721 +721 @@
+						// FIX: esc_html( $filter_operator )   /* or esc_attr / wp_kses_post depending on context */
 						echo '					<option value="contains" '.selected('contains', $filter_operator, false).'>'.__('contains', 'spark-gf-failed-submissions').'</option>'."\n";
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:704` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -704 +704 @@
+						// FIX: esc_html( $current_url )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<form id="entry_search_container" method="GET" action="'.esc_url(remove_query_arg(array('f', 'o', 'v'), $current_url)).'">'."\n";
```

### ⚫ XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:705` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -705 +705 @@
+						// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '	<input type="hidden" name="page" value="'.esc_attr($_GET['page']).'">'."\n";
```

### ⚫ XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:723` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -723 +723 @@
+						// FIX: esc_html( $filter_value )   /* or esc_attr / wp_kses_post depending on context */
 						echo '				<input type="text" value="'.esc_attr($filter_value).'" name="v" class="gform-filter-value">'."\n";
```

### ⚫ XSS — `includes/class-spark-gf-failed-submissions-gfaddon.php:732` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-spark-gf-failed-submissions-gfaddon.php
+++ b/includes/class-spark-gf-failed-submissions-gfaddon.php
@@ -732 +732 @@
+						// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '	<input type="hidden" name="page" value="'.esc_attr($_GET['page']).'">'."\n";
```

---

```
======================================
Round Summary

Target:          spark-gf-failed-submissions
Version:         1.3.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 4
Root Cause:      echo '<div class="notice notice-success"><p>'.sprintf(_n('%d record deleted succ
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
