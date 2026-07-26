# Vulnerability Scan Report — `wpschoolpress` v2.2.46

- Generated: 2026-07-26 07:35:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e4e4b920ee547e1b533d3f7a610e01d8ea77143daab4ee6366e190fc934e00ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 8 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 47 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 27 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `lib/wpsp-ajaxworks-student.php:462` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks-student.php
+++ b/lib/wpsp-ajaxworks-student.php
@@ -462 +462 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$avatar = wp_handle_upload($_FILES[$file], array(
```

### 🟡 DESERIALIZE — `includes/wpsp-createTimetable.php:81` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-createTimetable.php
+++ b/includes/wpsp-createTimetable.php
@@ -81 +81 @@
+// FIX: json_decode($get_sessions) OR unserialize($get_sessions, ['allowed_classes' => false])
 $get_sessions = unserialize($check_tt->heading);
```

### 🟡 DESERIALIZE — `includes/wpsp-editTimetable.php:24` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-editTimetable.php
+++ b/includes/wpsp-editTimetable.php
@@ -24 +24 @@
+// FIX: json_decode($get_sessions) OR unserialize($get_sessions, ['allowed_classes' => false])
 $get_sessions = unserialize($check_tt->heading);
```

### 🟡 DESERIALIZE — `includes/wpsp-newTimetable.php:75` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-newTimetable.php
+++ b/includes/wpsp-newTimetable.php
@@ -75 +75 @@
+// FIX: json_decode($get_sessions) OR unserialize($get_sessions, ['allowed_classes' => false])
 $get_sessions = unserialize($check_tt->heading);
```

### 🟡 DESERIALIZE — `includes/wpsp-studentProfile.php:646` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-studentProfile.php
+++ b/includes/wpsp-studentProfile.php
@@ -646 +646 @@
+// FIX: json_decode($classIDArray) OR unserialize($classIDArray, ['allowed_classes' => false])
 $classIDArray = unserialize($stinfo->class_id);
```

### 🟡 DESERIALIZE — `lib/wpsp-ajaxworks-student.php:585` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks-student.php
+++ b/lib/wpsp-ajaxworks-student.php
@@ -585 +585 @@
+// FIX: json_decode($stored_class_ids) OR unserialize($stored_class_ids, ['allowed_classes' => false])
 $stored_class_ids = maybe_unserialize($student->class_id);
```

### 🟡 DESERIALIZE — `lib/wpsp-ajaxworks-student.php:962` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks-student.php
+++ b/lib/wpsp-ajaxworks-student.php
@@ -962 +962 @@
+// FIX: json_decode($classIDArray) OR unserialize($classIDArray, ['allowed_classes' => false])
 $classIDArray = unserialize($stinfo->class_id);
```

### 🟡 DESERIALIZE — `pages/wpsp-payment.php:47` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-payment.php
+++ b/pages/wpsp-payment.php
@@ -47 +47 @@
+// FIX: json_decode($classid_da) OR unserialize($classid_da, ['allowed_classes' => false])
 $classid_da = maybe_unserialize($wpsp_stud_data[0]->class_id);
```

### 🟡 DESERIALIZE — `pages/wpsp-payment.php:52` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-payment.php
+++ b/pages/wpsp-payment.php
@@ -52 +52 @@
+// FIX: json_decode($courses) OR unserialize($courses, ['allowed_classes' => false])
 $courses = maybe_unserialize( $courses );
```

### 🟢 RCE — `lib/wpsp-ajaxworks-student.php:478` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `create_function`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches create_function

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks-student.php
+++ b/lib/wpsp-ajaxworks-student.php
@@ -478 +478 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $a ) + allowlist
 add_action('user_profile_update_errors', create_function('$a', '$a->add("avatar_error","<strong>".__("There was an error uploading the avatar:","kv_student_photo_edit")."</strong> ' . $avatar['error'] . '");'));
```

### 🟢 RCE — `lib/wpsp-ajaxworks-teacher.php:119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `create_function`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches create_function

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks-teacher.php
+++ b/lib/wpsp-ajaxworks-teacher.php
@@ -119 +119 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $a ) + allowlist
 add_action('user_profile_update_errors', create_function('$a', '$a->add("avatar_error","<strong>".__("There was an error uploading the avatar:","wpsp_teacher_photo_edit")."</strong> ' . esc_attr($avatar['error']) . '");'));
```

### 🟢 RCE — `lib/wpsp-ajaxworks-teacher.php:373` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `create_function`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches create_function

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks-teacher.php
+++ b/lib/wpsp-ajaxworks-teacher.php
@@ -373 +373 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $a ) + allowlist
 add_action('user_profile_update_errors', create_function('$a', '$a->add("avatar_error","<strong>".__("There was an error uploading the avatar:","wpsp_teacher_photo_edit")."</strong> ' . esc_attr($avatar['error']) . '");'));
```

### 🔵 FILE_UPLOAD — `lib/wpsp-ajaxworks-teacher.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks-teacher.php
+++ b/lib/wpsp-ajaxworks-teacher.php
@@ -105 +105 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$avatar = wp_handle_upload($_FILES['displaypicture'], array(
```

### 🔵 FILE_UPLOAD — `lib/wpsp-ajaxworks.php:2273` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks.php
+++ b/lib/wpsp-ajaxworks.php
@@ -2273 +2273 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$avatar = wp_handle_upload($_FILES['displaypicture'], array(
```

### 🔵 HEADER_INJECTION — `wpsp-school-login.php:503` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wpsp-school-login.php
+++ b/wpsp-school-login.php
@@ -503 +503 @@
+        // FIX: strip CR/LF and sanitize before header( $rp_cookie )
         setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
```

### ⚪ SQLI — `wpsp-layout.php:71` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpsp-layout.php
+++ b/wpsp-layout.php
@@ -71 +71 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $full_name )   /* never interpolate raw */
     $full_name = $wpdb->get_var( $query );
```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:136` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:AddStudent`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddStudent() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:137` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:UpdateStudent`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_UpdateStudent() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:142` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:undoImport`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_UndoImport() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:143` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:AddTeacher`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddTeacher() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:145` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:AddClass`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddClass() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:146` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:UpdateClass`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_UpdateClass() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:148` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:DeleteClass`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteClass() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:149` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:Updateregisterdeactive`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_Updateregisterdeactive() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:150` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:Updateregisteractive`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_Updateregisteractive() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:151` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bulkaproverequest`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_bulkaproverequest() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:152` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bulkdisaproverequest`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_bulkdisaproverequest() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:153` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:AddExam`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddExam() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:154` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:UpdateExam`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_UpdateExam() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:156` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:DeleteExam`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteExam() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:158` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:AttendanceEntry`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AttendanceEntry() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:159` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deleteAttendance`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteAttendance() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:164` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:AddSubject`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddSubject() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:166` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:UpdateSubject`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_UpdateSubject() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:167` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:DeleteSubject`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteSubject() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:169` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_timetable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_SaveTimetable() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:170` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deletsloat`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteTimetablesloat() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:171` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deletTimetable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteTimetable() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:172` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:addMark`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddMark() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:175` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:GenSetting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_GenSetting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:176` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:GenSettingsms`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_GenSettingsms() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:177` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:GenSettingsocial`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_GenSettingsocial() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:178` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:GenSettinglicensing`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_GenSettinglicensing() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:179` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:addSubField`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddSubField() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:180` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:updateSubField`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_UpdateSubField() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:181` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deleteSubField`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteSubField() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:182` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:manageGrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_ManageGrade() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:183` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:addEvent`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddEvent() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:184` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:updateEvent`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_UpdateEvent() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:185` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deleteEvent`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteEvent() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:187` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deleteAllLeaves`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteLeave() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:188` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:addLeaveDay`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddLeaveDay() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:191` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:addTransport`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_AddTransport() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:192` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:updateTransport`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_UpdateTransport() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:194` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deleteTransport`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteTransport() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:197` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:DeleteStudent`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteStudent() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:198` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:DeleteTeacher`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_DeleteTeacher() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:201` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:TeacherAttendanceEntry`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_TeacherAttendanceEntry() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:202` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:TeacherAttendanceDelete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_TeacherAttendanceDelete() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:206` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deleteNotify`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_deleteNotify() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:209` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:addNotify`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_addNotify() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:211` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:changepassword`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_changepassword() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpschoolpress.php:213` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ImportContents`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsp_Import_Dummy_contents() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `lib/wpsp-ajaxworks-student.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks-student.php
+++ b/lib/wpsp-ajaxworks-student.php
@@ -401 +401 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($response);
```

### ⚫ DESERIALIZE — `pages/wpsp-attendance.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-attendance.php
+++ b/pages/wpsp-attendance.php
@@ -241 +241 @@
+// FIX: json_decode($class_id_array) OR unserialize($class_id_array, ['allowed_classes' => false])
 $class_id_array = unserialize($stinfo->class_id);
```

### ⚫ DESERIALIZE — `pages/wpsp-attendance.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-attendance.php
+++ b/pages/wpsp-attendance.php
@@ -257 +257 @@
+// FIX: json_decode($classid_array) OR unserialize($classid_array, ['allowed_classes' => false])
 $classid_array = unserialize($stinfo->class_id);
```

### ⚫ DESERIALIZE — `pages/wpsp-attendance.php:345` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-attendance.php
+++ b/pages/wpsp-attendance.php
@@ -345 +345 @@
+// FIX: json_decode($class_id_array) OR unserialize($class_id_array, ['allowed_classes' => false])
 $class_id_array = unserialize($stinfo->class_id);
```

### ⚫ DESERIALIZE — `pages/wpsp-attendance.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-attendance.php
+++ b/pages/wpsp-attendance.php
@@ -360 +360 @@
+// FIX: json_decode($classid_array) OR unserialize($classid_array, ['allowed_classes' => false])
 $classid_array = unserialize($stinfo->class_id);
```

### ⚫ FILE_UPLOAD — `lib/wpsp-ajaxworks-teacher.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks-teacher.php
+++ b/lib/wpsp-ajaxworks-teacher.php
@@ -360 +360 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$avatar = wp_handle_upload($_FILES['displaypicture'], array(
```

### ⚫ OPEN_REDIRECT — `wpsp-school-login.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpsp-school-login.php
+++ b/wpsp-school-login.php
@@ -16 +16 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
         wp_redirect( set_url_scheme( $_SERVER['REQUEST_URI'], 'https' ) );
```

### ⚫ OPEN_REDIRECT — `wpsp-school-login.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpsp-school-login.php
+++ b/wpsp-school-login.php
@@ -19 +19 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_HOST'], home_url() ) )
         wp_redirect( 'https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] );
```

### ⚫ XSS — `includes/wpsp-classForm.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-classForm.php
+++ b/includes/wpsp-classForm.php
@@ -34 +34 @@
+// FIX: esc_html( $formname )   /* or esc_attr / wp_kses_post depending on context */
 <form name="<?php echo esc_attr($formname); ?>" id="<?php echo esc_attr($formname); ?>" method="post">
```

### ⚫ XSS — `includes/wpsp-classForm.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-classForm.php
+++ b/includes/wpsp-classForm.php
@@ -42 +42 @@
+					// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<h3 class="wpsp-card-title"><?php echo isset($_GET['id']) ?  esc_html__('Update Class Information', 'wpschoolpress') : esc_html__('Add Class Information', 'wpschoolpress'); ?></h3>
```

### ⚫ XSS — `includes/wpsp-classForm.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-classForm.php
+++ b/includes/wpsp-classForm.php
@@ -205 +205 @@
+							// FIX: esc_html( $buttonname )   /* or esc_attr / wp_kses_post depending on context */
 							<button type="submit" class="wpsp-btn wpsp-btn-success" id="c_submit"><?php echo esc_html($buttonname); ?></button>
```

### ⚫ XSS — `includes/wpsp-createTimetable.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-createTimetable.php
+++ b/includes/wpsp-createTimetable.php
@@ -127 +127 @@
+        // FIX: esc_html( $_POST['wpsp_class_name'] )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html(wpsp_GetClassName(sanitize_text_field($_POST['wpsp_class_name'])),'wpschoolpress');
```

### ⚫ XSS — `includes/wpsp-examForm.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-examForm.php
+++ b/includes/wpsp-examForm.php
@@ -23 +23 @@
+// FIX: esc_html( $formname )   /* or esc_attr / wp_kses_post depending on context */
 <form name="<?php echo esc_attr($formname);?>" action="#" id="<?php echo esc_attr($formname);?>" method="post">
```

### ⚫ XSS — `includes/wpsp-newTimetable.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-newTimetable.php
+++ b/includes/wpsp-newTimetable.php
@@ -111 +111 @@
+            // FIX: esc_html( $_POST['wpsp_class_name'] )   /* or esc_attr / wp_kses_post depending on context */
             <div class="wpsp-col-md-6 text-blue"><?php esc_html_e("Class","wpschoolpress");?> :<span class="text-black"> <?php echo esc_html(wpsp_GetClassName(sanitize_text_field($_POST['wpsp_class_name'])),'wpschoolpress'); ?></span></div>
```

### ⚫ XSS — `includes/wpsp-parentList.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-parentList.php
+++ b/includes/wpsp-parentList.php
@@ -54 +54 @@
+                  // FIX: esc_html( $currentSelectClass )   /* or esc_attr / wp_kses_post depending on context */
                   </li> <?php } ?> <?php $currentSelectClass =	isset($_POST['ClassID']) ? intval($_POST['ClassID']) : '0'; ?> <input type="hidden" name="ClassID" value="<?php  echo esc_attr($currentSelectClass); ?>">
```

### ⚫ XSS — `includes/wpsp-parentList.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-parentList.php
+++ b/includes/wpsp-parentList.php
@@ -74 +74 @@
+                  // FIX: esc_html( $currentSelectClass )   /* or esc_attr / wp_kses_post depending on context */
                   </li> <?php } ?> <?php $currentSelectClass =	isset($_POST['ClassID']) ? intval($_POST['ClassID']) : '0'; ?> <input type="hidden" name="ClassID" value="<?php echo esc_attr($currentSelectClass); ?>">
```

### ⚫ XSS — `includes/wpsp-parentList.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-parentList.php
+++ b/includes/wpsp-parentList.php
@@ -95 +95 @@
+                  // FIX: esc_html( $currentSelectClass )   /* or esc_attr / wp_kses_post depending on context */
                   </li> <?php } ?> <?php $currentSelectClass =	isset($_POST['ClassID']) ? intval($_POST['ClassID']) : '0'; ?> <input type="hidden" name="ClassID" value="<?php echo esc_attr($currentSelectClass); ?>">
```

### ⚫ XSS — `includes/wpsp-parentList.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpsp-parentList.php
+++ b/includes/wpsp-parentList.php
@@ -115 +115 @@
+                  // FIX: esc_html( $_POST['ClassID'] )   /* or esc_attr / wp_kses_post depending on context */
                   </li> <?php } ?> <input type="hidden" name="ClassID" value="<?php if(isset($_POST['ClassID'])) echo esc_attr(sanitize_text_field($_POST['ClassID'])); else echo 0; ?>">
```

### ⚫ XSS — `lib/wpsp-ajaxworks.php:1297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks.php
+++ b/lib/wpsp-ajaxworks.php
@@ -1297 +1297 @@
+	// FIX: esc_html( $_POST['student_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post(wpsp_AttReport(intval($_POST['student_id']) , 0));
```

### ⚫ XSS — `lib/wpsp-ajaxworks.php:2865` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks.php
+++ b/lib/wpsp-ajaxworks.php
@@ -2865 +2865 @@
+			// FIX: esc_html( $validation )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post($validation);
```

### ⚫ XSS — `lib/wpsp-ajaxworks.php:2975` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wpsp-ajaxworks.php
+++ b/lib/wpsp-ajaxworks.php
@@ -2975 +2975 @@
+			// FIX: esc_html( $validation )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post($validation);
```

### ⚫ XSS — `pages/wpsp-attendance.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-attendance.php
+++ b/pages/wpsp-attendance.php
@@ -67 +67 @@
+								// FIX: esc_html( $_POST['entry_date'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="text" class="wpsp-form-control select_date" id="AttendanceDate" value="<?php if(isset($_POST['entry_date'])) { echo esc_attr($_POST['entry_date']); } else { echo esc_attr(date('m/d/Y')); }?>" name="entry_date">
```

### ⚫ XSS — `pages/wpsp-registration-request.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-registration-request.php
+++ b/pages/wpsp-registration-request.php
@@ -25 +25 @@
+                                    // FIX: esc_html( $sel_classid )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="all" <?php if($sel_classid=='all') echo esc_html("selected","wpschoolpress"); ?>><?php esc_html_e( 'All', 'wpschoolpress' ); ?></option>
```

### ⚫ XSS — `pages/wpsp-registration-request.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-registration-request.php
+++ b/pages/wpsp-registration-request.php
@@ -28 +28 @@
+                                    // FIX: esc_html( $classes )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="<?php echo esc_attr($classes->t_type);?>" <?php if($sel_classid==$classes->t_type) echo esc_html("selected","wpschoolpress"); ?>><?php echo esc_html(ucfirst($classes->t_type));?></option>
```

### ⚫ SQLI — `pages/wpsp-settings.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-settings.php
+++ b/pages/wpsp-settings.php
@@ -244 +244 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $workinghour_namelist )   /* never interpolate raw */
                         $workinghour_namelist = $wpdb->get_var( $wpdb->prepare( "SELECT count( * ) AS total_hour FROM $workinghour_table WHERE HOUR = %s", $_POST['hname'] ) );
```

### ⚫ XSS — `pages/wpsp-teacher-attendance.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/wpsp-teacher-attendance.php
+++ b/pages/wpsp-teacher-attendance.php
@@ -22 +22 @@
+											// FIX: esc_html( $_POST['entry_date'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" class="wpsp-form-control select_date" id="AttendanceDate" value="<?php echo isset($_POST['entry_date'])? esc_attr($_POST['entry_date']) : esc_attr(date('m/d/Y')); ?>" name="entry_date">
```

### ⚫ HEADER_INJECTION — `wpsp-school-login.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpsp-school-login.php
+++ b/wpsp-school-login.php
@@ -401 +401 @@
+    // FIX: strip CR/LF and sanitize before header( $hasher )
     setcookie( 'wp-postpass_' . COOKIEHASH, $hasher->HashPassword( wp_unslash(sanitize_text_field( $_POST['post_password'] )) ), $expire, COOKIEPATH, COOKIE_DOMAIN, $secure );
```

---

```
======================================
Round Summary

Target:          wpschoolpress
Version:         2.2.46
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      63  FalsePositives(x-verified): 27
Root Cause:      $avatar = wp_handle_upload($_FILES[$file], array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
