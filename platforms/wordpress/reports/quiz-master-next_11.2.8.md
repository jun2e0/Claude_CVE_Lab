# Vulnerability Scan Report — `quiz-master-next` v11.2.8

- Generated: 2026-10-15 22:55:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8e87b18748ca5330dce3d8a7191fb36b923fe5a72a59bfd8e4680f64a059c124`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🔶 axis_review | 17 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 13 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `php/classes/question-types/class-question-review-file-upload.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/php/classes/question-types/class-question-review-file-upload.php
+++ b/php/classes/question-types/class-question-review-file-upload.php
@@ -65 +65 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$movefile              = wp_handle_upload( $uploaded_file, $upload_overrides );
```

### 🟡 SSRF — `php/admin/options-page-questions-tab.php:1341` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/admin/options-page-questions-tab.php
+++ b/php/admin/options-page-questions-tab.php
@@ -1341 +1341 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result   = wp_remote_post(
```

### 🟡 DESERIALIZE — `php/admin/options-page-style-tab.php:314` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/admin/options-page-style-tab.php
+++ b/php/admin/options-page-style-tab.php
@@ -314 +314 @@
+// FIX: json_decode($get_theme_settings) OR unserialize($get_theme_settings, ['allowed_classes' => false])
 $get_theme_settings         = maybe_unserialize($get_theme_settings);
```

### 🟡 XSS — `php/admin/settings-page.php:901` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/admin/settings-page.php
+++ b/php/admin/settings-page.php
@@ -901 +901 @@
+// FIX: esc_html( $quizzes )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span>' . count( $quizzes ) . esc_html__( ' Quiz have been updated!', 'quiz-master-next' ) . '</span>';
```

### 🟡 DESERIALIZE — `php/admin/tools-page.php:718` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/admin/tools-page.php
+++ b/php/admin/tools-page.php
@@ -718 +718 @@
+// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 $settings = maybe_unserialize($row->question_settings);
```

### 🟡 DESERIALIZE — `php/classes/class-qmn-quiz-manager.php:192` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/classes/class-qmn-quiz-manager.php
+++ b/php/classes/class-qmn-quiz-manager.php
@@ -192 +192 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize( $data );
```

### 🟡 DESERIALIZE — `php/shortcodes.php:196` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/shortcodes.php
+++ b/php/shortcodes.php
@@ -196 +196 @@
+// FIX: json_decode($results) OR unserialize($results, ['allowed_classes' => false])
 $results = maybe_unserialize( $results_data->quiz_results );
```

### 🟢 XSS — `php/admin/options-page-contact-tab.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/php/admin/options-page-contact-tab.php
+++ b/php/admin/options-page-contact-tab.php
@@ -64 +64 @@
+// FIX: esc_html( $show_fields )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" class="show-disabled-fields" <?php echo ('true' == $show_fields && true == $show_fields) ? 'checked' : ''; ?> >
```

### 🟢 FILE_UPLOAD — `php/classes/question-types/class-question-review-file-upload.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/php/classes/question-types/class-question-review-file-upload.php
+++ b/php/classes/question-types/class-question-review-file-upload.php
@@ -76 +76 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment( $attachment, $movefile['file'], 0 );
```

### 🟣 BROKEN_ACCESS_CONTROL — `php/admin/options-page-contact-tab.php:293` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qsm_show_disabled_contact_fields`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax qsm_show_disabled_contact_fields() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `php/classes/class-qmn-quiz-manager.php:99` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qsm_action_failed_submission_table`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax process_action_failed_submission_table() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `php/classes/class-qmn-quiz-manager.php:102` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qsm_check_fix_db`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax has_alter_table_issue_solved() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/classes/class-qsm-questions.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $multicategories_res reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/admin/quizzes-page.php:281` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $quiz_post_id reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/classes/class-qsm-tracking.php:136` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/classes/class-qsm-tracking.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/classes/class-qsm-tracking.php:138` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/classes/class-qsm-tracking.php:139` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/classes/class-qsm-tracking.php:140` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/classes/class-qsm-tracking.php:141` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/admin/dashboard-widgets.php:123` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $mlw_stat_total_active_quiz reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/admin/dashboard-widgets.php:124` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $mlw_stat_total_questions reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/admin/dashboard-widgets.php:126` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $mlw_stat_most_popular_quiz reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/admin/dashboard-widgets.php:127` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $mlw_stat_least_popular_quiz reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/admin/quizzes-page.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $question_types reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/admin/quizzes-page.php:135` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $quiz_views reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `php/admin/quizzes-page.php:144` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $quiz_results_count reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `php/admin/functions.php:90` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `php/admin/options-page-contact-tab.php:299` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=qsm_show_disabled_contact_fields, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `php/admin/admin-results-details-page.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/admin/admin-results-details-page.php
+++ b/php/admin/admin-results-details-page.php
@@ -137 +137 @@
+// FIX: json_decode($mlw_qmn_results_array) OR unserialize($mlw_qmn_results_array, ['allowed_classes' => false])
 $mlw_qmn_results_array = $results = maybe_unserialize( $results_data->quiz_results );
```

### ⚫ DESERIALIZE — `php/admin/admin-results-page.php:442` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/admin/admin-results-page.php
+++ b/php/admin/admin-results-page.php
@@ -442 +442 @@
+// FIX: json_decode($mlw_qmn_results_array) OR unserialize($mlw_qmn_results_array, ['allowed_classes' => false])
 $mlw_qmn_results_array = maybe_unserialize( $mlw_quiz_info->quiz_results );
```

### ⚫ XSS — `php/admin/options-page-contact-tab.php:289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/admin/options-page-contact-tab.php
+++ b/php/admin/options-page-contact-tab.php
@@ -289 +289 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $results );
```

### ⚫ XSS — `php/admin/options-page-questions-tab.php:1355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/admin/options-page-questions-tab.php
+++ b/php/admin/options-page-questions-tab.php
@@ -1355 +1355 @@
+// FIX: esc_html( $apiBody )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $apiBody );
```

### ⚫ DESERIALIZE — `php/classes/class-qmn-quiz-manager.php:848` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/classes/class-qmn-quiz-manager.php
+++ b/php/classes/class-qmn-quiz-manager.php
@@ -848 +848 @@
+// FIX: json_decode($quiz_result) OR unserialize($quiz_result, ['allowed_classes' => false])
 $quiz_result             = maybe_unserialize( $result_data['quiz_results'] );
```

### ⚫ XSS — `php/admin/admin-results-page.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/admin/admin-results-page.php
+++ b/php/admin/admin-results-page.php
@@ -323 +323 @@
+				// FIX: esc_html( $_GET['quiz_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="quiz_id" value="<?php echo intval( $_GET['quiz_id'] ); ?>" />
```

### ⚫ XSS — `php/admin/functions.php:1904` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/admin/functions.php
+++ b/php/admin/functions.php
@@ -1904 +1904 @@
+	// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=qmn_global_settings&tab=qsm-theme-defaults" class="nav-tab <?php echo ! empty( $_GET['tab'] ) && 'qsm-theme-defaults' === $_GET['tab'] ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Theme Defaults', 'quiz-master-next' ); ?></a>
```

### ⚫ XSS — `php/admin/quiz-options-page.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/admin/quiz-options-page.php
+++ b/php/admin/quiz-options-page.php
@@ -250 +250 @@
+							// FIX: esc_html( $_GET['quiz_id'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" id="edit_quiz_id" name="edit_quiz_id" value="<?php echo isset( $_GET['quiz_id'] ) && is_int( $_GET['quiz_id'] ) ? intval( $_GET['quiz_id'] ) : '0'; ?>" />
```

### ⚫ XSS — `php/admin/settings-page.php:810` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/admin/settings-page.php
+++ b/php/admin/settings-page.php
@@ -810 +810 @@
+				// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=qmn_global_settings&tab=qmn_global_settings" class="nav-tab <?php echo empty( $_GET['tab'] ) || 'qmn_global_settings' === $_GET['tab'] ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Main Settings', 'quiz-master-next' ); ?></a>
```

### ⚫ XSS — `php/admin/settings-page.php:811` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/admin/settings-page.php
+++ b/php/admin/settings-page.php
@@ -811 +811 @@
+				// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=qmn_global_settings&tab=quiz-default-options" class="nav-tab <?php echo ! empty( $_GET['tab'] ) && 'quiz-default-options' === $_GET['tab'] ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Quiz Default Options', 'quiz-master-next' ); ?></a>
```

### ⚫ XSS — `php/admin/settings-page.php:812` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/admin/settings-page.php
+++ b/php/admin/settings-page.php
@@ -812 +812 @@
+				// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=qmn_global_settings&tab=quiz-default-template" class="nav-tab <?php echo ! empty( $_GET['tab'] ) && 'quiz-default-template' === $_GET['tab'] ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Quiz Default Template', 'quiz-master-next' ); ?></a>
```

### ⚫ SQLI — `php/classes/class-qsm-quiz-api.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/classes/class-qsm-quiz-api.php
+++ b/php/classes/class-qsm-quiz-api.php
@@ -110 +110 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $results_data )   /* never interpolate raw */
 				$results_data = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}mlw_results WHERE result_id = %d", $request->get_param('result_id') ) );
```

### ⚫ SQLI — `php/classes/class-qsm-quiz-api.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/classes/class-qsm-quiz-api.php
+++ b/php/classes/class-qsm-quiz-api.php
@@ -355 +355 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 				$results = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . $wpdb->prefix . 'mlw_questions WHERE question_id=%d', $question_id ) );
```

---

```
======================================
Round Summary

Target:          quiz-master-next
Version:         11.2.8
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 13
Root Cause:      $movefile              = wp_handle_upload( $uploaded_file, $upload_overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
