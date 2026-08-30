# Vulnerability Scan Report — `events-manager-wpml` v2.1

- Generated: 2026-08-30 02:30:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `16b2c2face613ed19671ec56d93d8d6f94d8bf3c5aa713f66c6016cf48f4afa8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 CONTENT_DELETE — `em-wpml-io.php:383` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $EM_Ticket)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/em-wpml-io.php
+++ b/em-wpml-io.php
@@ -383 +383 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $wpdb->delete( $wpdb->prefix.'icl_translate', array('field_type'=>$field_name));
```

### 🟣 BROKEN_ACCESS_CONTROL — `em-wpml-io.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpml_save_job_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wp_ajax_wpml_save_job_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `em-wpml-admin.php:279` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $blog_ids reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `em-wpml-admin.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/em-wpml-admin.php
+++ b/em-wpml-admin.php
@@ -28 +28 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
                 wp_redirect(admin_url('edit.php?post_type=event&page='.$_REQUEST['page'].'&wpmlredirect=1&lang='.$lang));
```

### ⚫ SQLI — `events-manager-wpml.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/events-manager-wpml.php
+++ b/events-manager-wpml.php
@@ -485 +485 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $translation_id )   /* never interpolate raw */
 					$translation_id = $wpdb->get_var($wpdb->prepare("SELECT translation_id FROM {$wpdb->prefix}icl_translations WHERE (element_id=%s OR trid=%s) AND language_code=%s AND element_type=%s", $post_id, $trid, $lang, 'post_'.$post_type));
```

---

```
======================================
Round Summary

Target:          events-manager-wpml
Version:         2.1
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      $wpdb->delete( $wpdb->prefix.'icl_translate', array('field_type'=>$field_name));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
