# Vulnerability Scan Report — `gym-builder` v2.5.3

- Generated: 2026-09-17 12:03:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6fb1af5de6f41e766c9faad75c766167b5b8050e8b1b58bfb354bce886d371fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 8 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `inc/Controllers/Admin/Api/RestApi.php:349` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/inc/Controllers/Admin/Api/RestApi.php
+++ b/inc/Controllers/Admin/Api/RestApi.php
@@ -349 +349 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', $total );
```

### 🟢 PATH_TRAVERSAL — `inc/Controllers/Admin/ExportImport/Importer.php:416` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $csv_string)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/inc/Controllers/Admin/ExportImport/Importer.php
+++ b/inc/Controllers/Admin/ExportImport/Importer.php
@@ -416 +416 @@
+// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 fwrite( $handle, $csv_string );
```

### 🟢 FILE_UPLOAD — `inc/Controllers/Models/GymBuilderMail.php:18` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $args)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/inc/Controllers/Models/GymBuilderMail.php
+++ b/inc/Controllers/Models/GymBuilderMail.php
@@ -18 +18 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 move_uploaded_file($file_tmp, $file_path);
```

### 🟢 PATH_TRAVERSAL — `inc/Controllers/Models/GymBuilderMail.php:22` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $args)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/inc/Controllers/Models/GymBuilderMail.php
+++ b/inc/Controllers/Models/GymBuilderMail.php
@@ -22 +22 @@
+// FIX: sanitize_file_name( basename( $file_path ) ) + base-dir containment check
 unlink($file_path);
```

### 🟢 FILE_DELETE — `inc/Controllers/Models/GymBuilderMail.php:22` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $args)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/inc/Controllers/Models/GymBuilderMail.php
+++ b/inc/Controllers/Models/GymBuilderMail.php
@@ -22 +22 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink($file_path);
```

### 🟢 PRIVILEGE_ESCALATION — `inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `set_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches set_role

**Suggested fix (diff):**

```diff
--- a/inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php
+++ b/inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php
@@ -70 +70 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user->set_role('gym_builder_trainer');
```

### 🟢 CONTENT_DELETE — `inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php:83` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_user`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_user

**Suggested fix (diff):**

```diff
--- a/inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php
+++ b/inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php
@@ -83 +83 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 wp_delete_user($user_id);
```

### 🟢 AUTH_BYPASS — `inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php:204` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php
+++ b/inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php
@@ -204 +204 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 wp_set_current_user($user->ID);
```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/Controllers/TrainerLoginSystem/GymTrainerAuth.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_trainer_registration is [PUBLIC | CRITICAL] with guard=gym_builder_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `inc/Controllers/Admin/Api/RestApi.php:344` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_var with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/inc/Controllers/Admin/Api/RestApi.php
+++ b/inc/Controllers/Admin/Api/RestApi.php
@@ -344 +344 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $total )   /* never interpolate raw */
 		$total = $wpdb->get_var("SELECT COUNT(*) FROM $table_name" . (!empty($search) ? $wpdb->prepare(" WHERE member_name LIKE %s OR member_email LIKE %s", '%' . $wpdb->esc_like($search) . '%', '%' . $wpdb->esc_like($search) . '%') : ''));
```

---

```
======================================
Round Summary

Target:          gym-builder
Version:         2.5.3
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      $response->header( 'X-WP-Total', $total );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
