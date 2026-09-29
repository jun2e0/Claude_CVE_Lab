# Vulnerability Scan Report — `buddypress-learndash` v1.3.0

- Generated: 2026-09-29 22:39:15Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `239be8c68e3e5d8ce3d9e65a83cc763bbf9d397dfe573e797ff4628e8cb9bccd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `includes/bp-learndash-functions.php:244` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $group_id)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/includes/bp-learndash-functions.php
+++ b/includes/bp-learndash-functions.php
@@ -244 +244 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( "UPDATE {$wpdb->posts} SET post_title = '{$group->name}' WHERE id = {$forum_id}" );
```

### 🟢 LFI — `includes/bp-learndash-functions.php:310` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $course_id/$group_id)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/bp-learndash-functions.php
+++ b/includes/bp-learndash-functions.php
@@ -310 +310 @@
+// FIX: use an allowlist; validate_file($wp_upload_dir[ "basedir" ]) and restrict to a known base dir
 file_put_contents( $wp_upload_dir[ "basedir" ] . "/" . $tfile, file_get_contents( $attachment_src[0] ) );
```

### 🟢 PATH_TRAVERSAL — `includes/bp-learndash-functions.php:310` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $course_id/$group_id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/bp-learndash-functions.php
+++ b/includes/bp-learndash-functions.php
@@ -310 +310 @@
+// FIX: sanitize_file_name( basename( $wp_upload_dir[ "basedir" ] ) ) + base-dir containment check
 file_put_contents( $wp_upload_dir[ "basedir" ] . "/" . $tfile, file_get_contents( $attachment_src[0] ) );
```

### 🟢 XSS — `includes/bp-learndash-groups.php:91` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/bp-learndash-groups.php
+++ b/includes/bp-learndash-groups.php
@@ -91 +91 @@
+// FIX: esc_html( $group )   /* or esc_attr / wp_kses_post depending on context */
 ?><option value="<?php echo $group->id; ?>" <?php echo (( $course_group == $group->id )) ? 'selected' : ''; ?>><?php _e( $group->name, 'buddypress-learndash' ); ?></option><?php
```

### 🔵 OPTIONS_WRITE — `includes/admin.php:287` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -287 +287 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_site_option( 'buddypress_learndash_plugin_options', $submitted );
```

### 🔶 SQL_INJECTION — `includes/bp-learndash-functions.php:244` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $forum_id reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/bp-learndash-loader.php:134` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=attached_course_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/bp-learndash-loader.php:201` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=attached_lesson_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          buddypress-learndash
Version:         1.3.0
Finding:         sqli via wpdb->query
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      $wpdb->query( "UPDATE {$wpdb->posts} SET post_title = '{$group->name}' WHERE id 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
