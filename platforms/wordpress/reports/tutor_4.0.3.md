# Vulnerability Scan Report — `tutor` v4.0.3

- Generated: 2026-07-30 10:21:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `680581d5f7dc97ab09df5fb525da4e1c3fcc4c7039c6ada0c98a87854a4f31e3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🟣 authz_review | 40 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `classes/Options_V2.php:247` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/Options_V2.php
+++ b/classes/Options_V2.php
@@ -247 +247 @@
+		// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 		$data         = maybe_unserialize( $tutor_option );
```

### 🟠 LFI — `classes/Options_V2.php:440` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/Options_V2.php
+++ b/classes/Options_V2.php
@@ -440 +440 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( $data['tmp_name'] ), true );
```

### 🟠 PATH_TRAVERSAL — `classes/Options_V2.php:442` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/Options_V2.php
+++ b/classes/Options_V2.php
@@ -442 +442 @@
+		// FIX: sanitize_file_name( basename( $data['tmp_name'] ) ) + base-dir containment check
 		unlink( $data['tmp_name'] );
```

### 🟠 FILE_DELETE — `classes/Options_V2.php:442` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/Options_V2.php
+++ b/classes/Options_V2.php
@@ -442 +442 @@
+		// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 		unlink( $data['tmp_name'] );
```

### 🟠 OPTIONS_WRITE — `classes/Options_V2.php:568` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Options_V2.php
+++ b/classes/Options_V2.php
@@ -568 +568 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'tutor_option', $option );
```

### 🟠 HEADER_INJECTION — `classes/Utils.php:6934` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/Utils.php
+++ b/classes/Utils.php
@@ -6934 +6934 @@
+		// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 		setcookie( $rp_cookie, ' ', tutor_time() - YEAR_IN_SECONDS, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
```

### 🟢 DESERIALIZE — `classes/Options_V2.php:115` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/Options_V2.php
+++ b/classes/Options_V2.php
@@ -115 +115 @@
+// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 $this->options = (array) maybe_unserialize( get_option( 'tutor_option' ) );
```

### 🟢 OPTIONS_WRITE — `classes/Options_V2.php:321` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Options_V2.php
+++ b/classes/Options_V2.php
@@ -321 +321 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'tutor_option', $tutor_settings_log[ $apply_id ]['dataset'] );
```

### 🟢 OPTIONS_WRITE — `classes/Options_V2.php:345` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Options_V2.php
+++ b/classes/Options_V2.php
@@ -345 +345 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'tutor_settings_log', $tutor_settings_log, false );
```

### 🟢 OPTIONS_WRITE — `classes/Options_V2.php:1963` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Options_V2.php
+++ b/classes/Options_V2.php
@@ -1963 +1963 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'tutor_settings_log', $update_option );
```

### 🟢 OPTIONS_WRITE — `classes/Tools_V2.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Tools_V2.php
+++ b/classes/Tools_V2.php
@@ -55 +55 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'tutor_option', $tutor_settings_log[ $apply_id ]['dataset'] );
```

### 🟢 OPTIONS_WRITE — `classes/Tutor_Setup.php:93` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Tutor_Setup.php
+++ b/classes/Tutor_Setup.php
@@ -93 +93 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'tutor_option', $options );
```

### 🟢 DESERIALIZE — `classes/Utils.php:260` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/Utils.php
+++ b/classes/Utils.php
@@ -260 +260 @@
+// FIX: json_decode($option) OR unserialize($option, ['allowed_classes' => false])
 $option = (array) maybe_unserialize( get_option( 'tutor_option' ) );
```

### 🟢 DESERIALIZE — `classes/Utils.php:318` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $value); second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/Utils.php
+++ b/classes/Utils.php
@@ -318 +318 @@
+// FIX: json_decode($option) OR unserialize($option, ['allowed_classes' => false])
 $option         = (array) maybe_unserialize( get_option( 'tutor_option' ) );
```

### 🟢 OPTIONS_WRITE — `classes/Utils.php:320` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Utils.php
+++ b/classes/Utils.php
@@ -320 +320 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'tutor_option', $option );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Addons.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:addon_enable_disable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax addon_enable_disable() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Admin.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_do_not_show_feature_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax handle_do_not_show_feature_page() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Ajax.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:delete_tutor_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_tutor_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Ajax.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_announcement_create`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax create_or_update_announcement() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Ajax.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_announcement_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_announcement() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course.php:139` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_save_topic`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_save_topic() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course.php:140` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_delete_topic`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_delete_topic() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course.php:151` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_delete_dashboard_course`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_delete_dashboard_course() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course.php:247` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_clear_review_popup_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax clear_review_popup_data() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course.php:256` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_update_course_content_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_update_course_content_order() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course.php:293` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_create_new_draft_course`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_create_new_draft_course() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course.php:295` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_create_course`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_create_course() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course.php:298` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_update_course`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_update_course() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course.php:299` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_unlink_page_builder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_unlink_page_builder() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course_Filter.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tutor_course_filter_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler load_listing() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Course_List.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_change_course_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_change_course_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Instructor.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_save_instructor_home_sections_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_save_home_sections_order() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Instructor.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_save_instructor_home_sections_visibility`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_save_home_section_visibility() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Lesson.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tutor_render_lesson_content`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler tutor_render_lesson_content() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Lesson.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_save_lesson`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_save_lesson() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Lesson.php:82` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_delete_lesson`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_delete_lesson() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Options_V2.php:88` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_option_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_option_save() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Options_V2.php:89` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_option_default_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_option_default_save() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Options_V2.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_delete_single_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_delete_single_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Options_V2.php:95` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_apply_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_apply_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Quiz.php:125` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_quiz_timeout`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_quiz_timeout() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Quiz.php:143` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_quiz_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_quiz_delete() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Q_And_A.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_qna_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_qna_update() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Student.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_social_profile`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_social_profile() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Student.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_profile_password_reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_reset_password() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Student.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_update_profile`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_profile() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/User.php:109` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_user_photo_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_user_photo() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/User.php:118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_switch_profile`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_switch_profile() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/User.php:119` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_complete_tour`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_complete_tour() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/UserPreference.php:216` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_reset_user_preferences`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_reset_user_preferences() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Withdraw.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_save_withdraw_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_save_withdraw_account() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Withdraw.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_make_an_withdraw`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_make_an_withdraw() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ecommerce/BillingController.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_save_billing_info`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_billing_info() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/kirki/backend/Ajax.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_handle_api_calls`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax tutor_handle_api_calls() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/droip/backend/Ajax.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_handle_api_calls`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax tutor_handle_api_calls() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `classes/User.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/classes/User.php
+++ b/classes/User.php
@@ -414 +414 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$movefile         = wp_handle_upload( $photo, $upload_overrides );
```

### ⚫ LFI — `ecommerce/PaymentHandler.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/ecommerce/PaymentHandler.php
+++ b/ecommerce/PaymentHandler.php
@@ -69 +69 @@
+			// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 			'stream' => file_get_contents( 'php://input' ),
```

### ⚫ XSS — `classes/Utils.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Utils.php
+++ b/classes/Utils.php
@@ -102 +102 @@
+			// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<script>window.location.href = ' . "'" . esc_url( $url ) . "';" . '</script>';
```

### ⚫ XSS — `classes/Utils.php:6453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Utils.php
+++ b/classes/Utils.php
@@ -6453 +6453 @@
+		// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" name="_wp_http_referer" value="' . esc_url( $url ) . '">';
```

### ⚫ XSS — `templates/dashboard/registration.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/dashboard/registration.php
+++ b/templates/dashboard/registration.php
@@ -41 +41 @@
+			// FIX: esc_html( $_GET['enrol_course_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="tutor_course_enroll_attempt" value="<?php echo isset( $_GET['enrol_course_id'] ) ? (int) $_GET['enrol_course_id'] : ''; ?>">
```

### ⚫ XSS — `views/options/tools.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/options/tools.php
+++ b/views/options/tools.php
@@ -23 +23 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<ul class="tutor-option-tabs tutor-nav tutor-nav-pills tutor-nav-v tutor-position-sticky" style="top: 110px;" data-page="<?php echo esc_attr( wp_unslash( $_GET['page'] ) ); ?>">
```

---

```
======================================
Round Summary

Target:          tutor
Version:         4.0.3
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      55  FalsePositives(x-verified): 6
Root Cause:      $data         = maybe_unserialize( $tutor_option );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
