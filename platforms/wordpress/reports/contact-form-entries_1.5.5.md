# Vulnerability Scan Report — `contact-form-entries` v1.5.5

- Generated: 2026-07-27 00:21:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5f910a50395cc1e1b64e57c700e2739e2f17c95913b6dbcc72fada37fa9ae89`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `contact-form-entries.php:3118` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/contact-form-entries.php
+++ b/contact-form-entries.php
@@ -3118 +3118 @@
- setcookie('vx_user', $vx_id, time()+25920000, '/');   
+ // FIX: strip CR/LF and sanitize before header( $vx_id )
+ setcookie('vx_user', $vx_id, time()+25920000, '/');
```

### 🟠 RCE — `includes/plugin-pages.php:802` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/plugin-pages.php
+++ b/includes/plugin-pages.php
@@ -802 +802 @@
+      // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $extra_tabs[$tab] ) + allowlist
       call_user_func($extra_tabs[$tab]['function']);
```

### 🟡 SQLI — `includes/data.php:203` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/data.php
+++ b/includes/data.php
@@ -203 +203 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $arr['unread'] )   /* never interpolate raw */
 $arr['unread']=$wpdb->get_results($sql_unread,ARRAY_A);
```

### 🟡 SQLI — `includes/data.php:207` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/data.php
+++ b/includes/data.php
@@ -207 +207 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $arr['total'] )   /* never interpolate raw */
 $arr['total']=$wpdb->get_results($sql_unread,ARRAY_A);
```

### 🟡 SQLI — `includes/data.php:304` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/data.php
+++ b/includes/data.php
@@ -304 +304 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items=$wpdb->get_var($sql_t);
```

### 🟡 SQLI — `includes/data.php:353` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/data.php
+++ b/includes/data.php
@@ -353 +353 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results=$wpdb->get_results($sql, ARRAY_A);
```

### 🟢 OPEN_REDIRECT — `includes/plugin-pages.php:671` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/plugin-pages.php
+++ b/includes/plugin-pages.php
@@ -671 +671 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $link, home_url() ) )
 wp_redirect($link.'&msg=1');
```

### 🔵 XSS — `includes/plugin-pages.php:1076` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-pages.php
+++ b/includes/plugin-pages.php
@@ -1076 +1076 @@
-  else if(!empty($_POST["save"])){ //var_dump($_REQUEST); die(); 
+  // FIX: esc_html( $_POST["save"] )   /* or esc_attr / wp_kses_post depending on context */
+  else if(!empty($_POST["save"])){ //var_dump($_REQUEST); die();
```

### 🔵 FILE_UPLOAD — `includes/plugin-pages.php:1222` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-pages.php
+++ b/includes/plugin-pages.php
@@ -1222 +1222 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     if ( false === @move_uploaded_file( $tmp_file, $new_file ) ) {
```

### ⚪ XSS — `templates/dashboard.php:107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/dashboard.php
+++ b/templates/dashboard.php
@@ -107 +107 @@
-             <span style="<?php if(! (isset($_REQUEST['time']) && $_REQUEST['time'] == "custom")){echo "display:none";} ?>" class="crm_custom_range"> 
+             // FIX: esc_html( $_REQUEST['time'] )   /* or esc_attr / wp_kses_post depending on context */
+             <span style="<?php if(! (isset($_REQUEST['time']) && $_REQUEST['time'] == "custom")){echo "display:none";} ?>" class="crm_custom_range">
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp/crmperks-notices.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vxcf_form_review_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/leads.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/leads.php
+++ b/templates/leads.php
@@ -329 +329 @@
+  // FIX: esc_html( $_REQUEST['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="text" name="start_date" placeholder="<?php _e('From Date','contact-form-entries') ?>" value="<?php if(isset($_REQUEST['start_date'])){echo esc_attr($_REQUEST['start_date']);}?>" class="vxc_date crm_input_inline" style="width: 100px">
```

### ⚫ XSS — `templates/leads.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/leads.php
+++ b/templates/leads.php
@@ -330 +330 @@
+  // FIX: esc_html( $_REQUEST['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="text" class="vxc_date crm_input_inline" value="<?php if(isset($_REQUEST['end_date'])){echo esc_attr($_REQUEST['end_date']);}?>" placeholder="<?php _e('To Date','contact-form-entries') ?>" name="end_date"  style="width: 100px">
```

---

```
======================================
Round Summary

Target:          contact-form-entries
Version:         1.5.5
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 2
Root Cause:      setcookie('vx_user', $vx_id, time()+25920000, '/');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
