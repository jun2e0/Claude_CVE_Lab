# Vulnerability Scan Report — `suretriggers` v1.1.34

- Generated: 2026-07-30 01:39:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `514a62b1c0d8d81eb35866f0adb68bb5259781129202aa2f1e01f437190cd13f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 46 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:186` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:suretriggers_rating_clicked`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax suretriggers_handle_rating_clicked() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Admin/Views/st-admin-outgoing-req-page.php:391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Views/st-admin-outgoing-req-page.php
+++ b/src/Admin/Views/st-admin-outgoing-req-page.php
@@ -391 +391 @@
+			// FIX: esc_html( $_REQUEST['status_filter'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="status_filter" value="' . esc_attr( sanitize_text_field( $_REQUEST['status_filter'] ) ) . '">';
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8080` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8080 +8080 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}lifterlms_user_postmeta  as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.post_id WHERE postmeta.meta_value='enrolled' AND postmeta.meta_key=%s AND posts.post_type=%s ORDER BY postmeta.meta_id DESC", '_status', $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8082` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8082 +8082 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}lifterlms_user_postmeta  as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.post_id WHERE postmeta.post_id = %s AND postmeta.meta_value='enrolled' AND postmeta.meta_key=%s AND posts.post_type=%s ORDER BY postmeta.meta_id DESC", $post_id, '_status', $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8086` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8086 +8086 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}lifterlms_user_postmeta  as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.post_id WHERE postmeta.meta_value='cancelled' AND postmeta.meta_key=%s AND posts.post_type=%s ORDER BY postmeta.meta_id DESC", '_status', $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8088` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8088 +8088 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}lifterlms_user_postmeta  as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.post_id WHERE postmeta.post_id = %s AND postmeta.meta_value='cancelled' AND postmeta.meta_key=%s AND posts.post_type=%s ORDER BY postmeta.meta_id DESC", $post_id, '_status', $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8092` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8092 +8092 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}lifterlms_user_postmeta  as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.post_id WHERE postmeta.meta_value='cancelled' AND postmeta.meta_key=%s AND posts.post_type=%s ORDER BY postmeta.meta_id DESC", '_status', $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8094` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8094 +8094 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}lifterlms_user_postmeta  as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.post_id WHERE postmeta.post_id = %s AND postmeta.meta_value='cancelled' AND postmeta.meta_key=%s AND posts.post_type=%s ORDER BY postmeta.meta_id DESC", $post_id, '_status', $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8098` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8098 +8098 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}lifterlms_user_postmeta  as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.post_id WHERE postmeta.meta_value='yes' AND postmeta.meta_key=%s AND posts.post_type=%s", $meta_key, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8100 +8100 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}lifterlms_user_postmeta  as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.post_id WHERE postmeta.post_id = %s AND postmeta.meta_value='yes' AND postmeta.meta_key=%s AND posts.post_type=%s", $post_id, $meta_key, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8207 +8207 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}posts as posts WHERE posts.post_type=%s", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:8209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -8209 +8209 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM  {$wpdb->prefix}posts as posts WHERE posts.ID=%s AND posts.post_type=%s", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11658 +11658 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_courses as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.course_id WHERE postmeta.progress_percent=100 AND posts.post_type=%s order by postmeta.user_course_id DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11660 +11660 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_courses as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.course_id WHERE postmeta.course_id = %s AND postmeta.progress_percent=100 AND posts.post_type=%s order by postmeta.user_course_id DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11665` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11665 +11665 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_lessons as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.lesson_id WHERE posts.post_type=%s order by postmeta.user_lesson_id DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11667 +11667 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_lessons as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.lesson_id WHERE postmeta.lesson_id=%s AND posts.post_type=%s order by postmeta.user_lesson_id DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11672` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11672 +11672 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_quizzes as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.quiz_id WHERE postmeta.status='passed' AND posts.post_type=%s order by postmeta.user_quiz_id DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11674` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11674 +11674 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_quizzes as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.quiz_id WHERE postmeta.quiz_id=%s AND postmeta.status='passed' AND posts.post_type=%s order by postmeta.user_quiz_id DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11679 +11679 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_quizzes as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.quiz_id WHERE postmeta.status='failed' AND posts.post_type=%s order by postmeta.user_quiz_id DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11681` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11681 +11681 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_quizzes as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.quiz_id WHERE postmeta.quiz_id=%s AND postmeta.status='failed' AND posts.post_type=%s order by postmeta.user_quiz_id DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11686` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11686 +11686 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_courses as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.course_id WHERE postmeta.status='enrolled' AND posts.post_type=%s order by postmeta.user_course_id DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:11688` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -11688 +11688 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}stm_lms_user_courses as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.course_id WHERE postmeta.course_id=%s AND postmeta.status='enrolled' AND posts.post_type=%s order by postmeta.user_course_id DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:18369` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -18369 +18369 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}masteriyo_user_activities as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.item_id WHERE postmeta.activity_status='completed' AND posts.post_type=%s order by postmeta.id DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:18371` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -18371 +18371 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}masteriyo_user_activities as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.item_id WHERE postmeta.item_id = %s AND postmeta.activity_status='completed' AND posts.post_type=%s order by postmeta.id DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:18377` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -18377 +18377 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}masteriyo_user_activities as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.item_id WHERE postmeta.activity_status='completed' AND postmeta.activity_type='quiz' AND posts.post_type=%s order by postmeta.user_item_id DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:18379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -18379 +18379 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}masteriyo_user_activities as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.item_id WHERE postmeta.item_id=%s AND postmeta.activity_type='quiz' OR postmeta.activity_status='completed' AND posts.post_type=%s order by postmeta.id DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:19871` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -19871 +19871 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}comments as postmeta JOIN {$wpdb->prefix}posts as posts ON posts.ID=postmeta.comment_post_ID WHERE postmeta.comment_post_ID = %s AND postmeta.comment_type='course_completed' AND posts.post_type=%s order by postmeta.comment_ID DESC LIMIT 1", $course_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20310 +20310 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}posts WHERE post_status='completed' AND post_type=%s order by ID DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20312 +20312 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}posts WHERE post_parent = %s AND post_status='completed' AND post_type=%s order by ID DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20316 +20316 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}comments as comment JOIN {$wpdb->prefix}posts as posts ON posts.ID=comment.comment_post_ID WHERE comment.comment_approved='approved' AND comment.comment_type='tutor_q_and_a' AND posts.post_type=%s order by comment.comment_ID DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20318 +20318 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}comments as comment JOIN {$wpdb->prefix}posts as posts ON posts.ID=comment.comment_post_ID WHERE comment.comment_post_ID = %s AND comment.comment_approved='approved' AND comment.comment_type='tutor_q_and_a' AND posts.post_type=%s order by comment.comment_ID DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20322 +20322 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tutor_quiz_attempts as quiz JOIN {$wpdb->prefix}posts as posts ON posts.ID=quiz.quiz_id WHERE quiz.attempt_status='attempt_ended' AND quiz.earned_marks >= quiz.total_marks AND posts.post_type=%s order by quiz.attempt_id DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20324 +20324 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tutor_quiz_attempts as quiz JOIN {$wpdb->prefix}posts as posts ON posts.ID=quiz.quiz_id WHERE quiz.quiz_id = %s AND quiz.attempt_status='attempt_ended' AND quiz.earned_marks >= quiz.total_marks AND posts.post_type=%s order by quiz.attempt_id DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20328 +20328 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tutor_quiz_attempts as quiz JOIN {$wpdb->prefix}posts as posts ON posts.ID=quiz.quiz_id WHERE quiz.attempt_status='attempt_ended' AND quiz.earned_marks < quiz.total_marks AND posts.post_type=%s order by quiz.attempt_id DESC LIMIT 1", $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20330 +20330 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tutor_quiz_attempts as quiz JOIN {$wpdb->prefix}posts as posts ON posts.ID=quiz.quiz_id WHERE quiz.quiz_id = %s AND quiz.attempt_status='attempt_ended' AND quiz.earned_marks < quiz.total_marks AND posts.post_type=%s order by quiz.attempt_id DESC LIMIT 1", $post_id, $post_type ) );
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20338` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20338 +20338 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tutor_quiz_attempts as quiz JOIN {$wpdb->prefix}posts as posts ON posts.ID=quiz.quiz_id WHERE earned_marks $condition_compare %d AND quiz.attempt_status='attempt_ended' AND posts.post_type=%s order by quiz.attempt_id DESC LIMIT 1", $percentage, $post_type ) ); //phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:20340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -20340 +20340 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 				$result = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tutor_quiz_attempts as quiz JOIN {$wpdb->prefix}posts as posts ON posts.ID=quiz.quiz_id WHERE earned_marks $condition_compare %d AND quiz.quiz_id = %s AND quiz.attempt_status='attempt_ended' AND posts.post_type=%s order by quiz.attempt_id DESC LIMIT 1", $percentage, $post_id, $post_type ) ); //phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21635` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21635 +21635 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare($sql, $post_type, 'publish'), ARRAY_A );// @phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21638` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21638 +21638 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare($sql, $post_type, 'rejected'), ARRAY_A );// @phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21642 +21642 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare( $sql, $post_type, '%rating%' ), ARRAY_A );// @phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21646 +21646 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare( $sql, 1, $post_type, '%rating%', 'post_reviews' ), ARRAY_A );// @phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21649 +21649 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare($sql, $post_type), ARRAY_A );// @phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21652` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21652 +21652 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare( $sql, $post_type ), ARRAY_A );// @phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21661` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21661 +21661 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare( $sql, $post_type, '%rating%' ), ARRAY_A );// @phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21664` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21664 +21664 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare( $sql, 'post_wall', $post_type, 1 ), ARRAY_A );// @phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21667 +21667 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare( $sql, 'post_timeline', 1, $post_type ), ARRAY_A );// @phpcs:ignore
```

### ⚫ SQLI — `src/Controllers/GlobalSearchController.php:21675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/GlobalSearchController.php
+++ b/src/Controllers/GlobalSearchController.php
@@ -21675 +21675 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results      = $wpdb->get_results( $wpdb->prepare( $sql, $post_type ), ARRAY_A );// @phpcs:ignore
```

---

```
======================================
Round Summary

Target:          suretriggers
Version:         1.1.34
Finding:         broken_access_control via authed-ajax:suretriggers_rating_clicked
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 46
Root Cause:      wp_ajax_suretriggers_rating_clicked -> suretriggers_handle_rating_clicked()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
