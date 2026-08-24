# Vulnerability Scan Report — `cp-polls` v1.0.85

- Generated: 2026-08-24 12:20:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a7799d472eabaed57c4ba2517dd3dc1a5d088a1fb03ef20b479e8de7ccf95f96`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 7 |
| 🔶 axis_review | 14 |
| 🔵 inconclusive_authgated | 12 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 19 |

## Findings (candidates / confirmed)

### 🟡 XSS — `cp-admin-int-message-list.inc.php:139` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -139 +139 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo paginate_links(  array(
```

### 🟡 XSS — `cp-admin-int-message-list.inc.php:170` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -170 +170 @@
+// FIX: esc_html( $events[$i] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo $events[$i]->id; ?></td>
```

### 🟡 DESERIALIZE — `cp-admin-int-message-list.inc.php:176` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -176 +176 @@
+// FIX: json_decode($posted_data) OR unserialize($posted_data, ['allowed_classes' => false])
 $posted_data = unserialize($events[$i]->posted_data);
```

### 🟡 XSS — `cp-admin-int-message-list.inc.php:182` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -182 +182 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace("\n","<br />", str_replace('<','&lt;',$data) );
```

### 🟡 DESERIALIZE — `cp-admin-int-report.inc.php:58` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -58 +58 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($item->posted_data);
```

### 🟡 XSS — `cp-admin-int-report.inc.php:224` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -224 +224 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo $value.' times: '.esc_html(strlen($item)>50?substr($item,1,50).'...':substr($item,1));
```

### 🟡 SSRF — `cp-feedback.php:57` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-feedback.php
+++ b/cp-feedback.php
@@ -57 +57 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:118` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -118 +118 @@
-    update_option( 'CP_POLLS_LOAD_SCRIPTS', ($_GET["scr"]=="1"?"0":"1") );   
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+    update_option( 'CP_POLLS_LOAD_SCRIPTS', ($_GET["scr"]=="1"?"0":"1") );
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:148` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -148 +148 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_POLLS_rep_enable', sanitize_text_field($_POST["CP_POLLS_rep_enable"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:149` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -149 +149 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_POLLS_rep_days', sanitize_text_field($_POST["CP_POLLS_rep_days"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:150` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -150 +150 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_POLLS_rep_hour', sanitize_text_field($_POST["CP_POLLS_rep_hour"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:151` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -151 +151 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_POLLS_rep_emails', sanitize_text_field($_POST["CP_POLLS_rep_emails"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:152` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -152 +152 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_POLLS_fp_from_email', sanitize_text_field($_POST["CP_POLLS_fp_from_email"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:153` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -153 +153 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_POLLS_rep_subject', sanitize_text_field($_POST["CP_POLLS_rep_subject"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:154` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -154 +154 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_POLLS_rep_emailformat', sanitize_text_field($_POST["CP_POLLS_rep_emailformat"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -155 +155 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_POLLS_rep_message', sanitize_text_field($_POST["CP_POLLS_rep_message"]));
```

### 🔵 LFI — `cp-admin-int-message-list.inc.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -39 +39 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     if (($handle = fopen($_FILES['importfile']['tmp_name'], "r")) !== FALSE) {
```

### 🔵 FILE_UPLOAD — `cp-main-class.inc.php:673` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -673 +673 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $movefile = wp_handle_upload( $_FILES[$item], array( 'test_form' => false ) );
```

### 🔵 OPTIONS_WRITE — `cp-main-class.inc.php:950` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -950 +950 @@
-            update_option('CP_POLLS_CSS', base64_encode(sanitize_textarea_field($_POST["editionarea"])));  
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+            update_option('CP_POLLS_CSS', base64_encode(sanitize_textarea_field($_POST["editionarea"])));
```

### ⚪ XSS — `cp-main-class.inc.php:1148` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -1148 +1148 @@
+                // FIX: esc_html( $item[$i] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '"'.str_replace('"','""', $item[$i]).'",';
```

### 🔶 RCE — `cp-main-class.inc.php:303` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:309` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:310` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:315` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:316` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:318` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:319` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:321` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:323` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:329` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:333` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:348` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:349` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `cp-main-class.inc.php:355` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in insert_public_item - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `cp-admin-int-list.inc.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -132 +132 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("ALTER TABLE {$tab} CHANGE {$name} {$name} {$type} COLLATE `{$target_charset}`");
```

### ⚫ XSS — `banner.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/banner.php
+++ b/banner.php
@@ -30 +30 @@
+					// FIX: esc_html( $codepeople_promote_banner_plugins[$_POST['codepeople_promote_banner_plugin'] )   /* or esc_attr / wp_kses_post depending on context */
 					print '<script>document.location.href="'.esc_js($codepeople_promote_banner_plugins[$_POST['codepeople_promote_banner_plugin']]['plugin_url']).'";</script>';
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -80 +80 @@
-    $wpdb->query( $wpdb->prepare( 'UPDATE `'.$wpdb->prefix.$this->table_items.'` SET form_name=%s WHERE id=%d', strip_tags($_GET["name"]), $_GET['u'] ) );    
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query( $wpdb->prepare( 'UPDATE `'.$wpdb->prefix.$this->table_items.'` SET form_name=%s WHERE id=%d', strip_tags($_GET["name"]), $_GET['u'] ) );
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -92 +92 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query( $wpdb->prepare('DELETE FROM `'.$wpdb->prefix.$this->table_items.'` WHERE id=%d', $_GET['d']) );
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -103 +103 @@
-    $myrows = $wpdb->get_row( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix.$this->table_items." WHERE id=%s", $_GET['c'])  , ARRAY_A);    
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
+    $myrows = $wpdb->get_row( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix.$this->table_items." WHERE id=%s", $_GET['c'])  , ARRAY_A);
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -24 +24 @@
-    $wpdb->query( $wpdb->prepare( 'DELETE FROM `'.$wpdb->prefix.$this->table_messages.'` WHERE id=%d', $_GET['ld'] ) );       
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query( $wpdb->prepare( 'DELETE FROM `'.$wpdb->prefix.$this->table_messages.'` WHERE id=%d', $_GET['ld'] ) );
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -99 +99 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         document.location = 'options-general.php?page=<?php echo $this->menu_parameter; ?>&rsave=<?php echo $nonce; ?>&cal=<?php echo intval($_GET["cal"]); ?>&list=1&ld='+id+'&r='+Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -119 +119 @@
- <nobr>Search for: <input type="text" name="search" value="<?php echo esc_attr( isset($_GET["search"]) ? $_GET["search"] : '' ); ?>" /> &nbsp; &nbsp; &nbsp;</nobr> 
+ // FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
+ <nobr>Search for: <input type="text" name="search" value="<?php echo esc_attr( isset($_GET["search"]) ? $_GET["search"] : '' ); ?>" /> &nbsp; &nbsp; &nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -120 +120 @@
+ // FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
  <nobr>From: <input type="text" id="dfrom" name="dfrom" value="<?php echo esc_attr( isset($_GET["dfrom"]) ? $_GET["dfrom"] : '' ); ?>" /> &nbsp; &nbsp; &nbsp; </nobr>
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -121 +121 @@
+ // FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
  <nobr>To: <input type="text" id="dto" name="dto" value="<?php echo esc_attr( isset($_GET["dto"]) ? $_GET["dto"] : '' ); ?>" /> &nbsp; &nbsp; &nbsp; </nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -132 +132 @@
+ // FIX: esc_html( $_GET["field"] )   /* or esc_attr / wp_kses_post depending on context */
  <input type="hidden" name="field" value="<?php echo esc_attr($_GET["field"]); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -133 +133 @@
- <nobr>Search for: <input type="text" name="search" value="<?php echo esc_attr( !empty($_GET["search"]) ? $_GET["search"] : '' ); ?>" /> &nbsp; &nbsp; &nbsp;</nobr> 
+ // FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
+ <nobr>Search for: <input type="text" name="search" value="<?php echo esc_attr( !empty($_GET["search"]) ? $_GET["search"] : '' ); ?>" /> &nbsp; &nbsp; &nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -134 +134 @@
+ // FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
  <nobr>From: <input type="text" id="dfrom" name="dfrom" value="<?php echo esc_attr( !empty($_GET["dfrom"]) ? $_GET["dfrom"] : '' ); ?>" /> &nbsp; &nbsp; &nbsp; </nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -135 +135 @@
+ // FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
  <nobr>To: <input type="text" id="dto" name="dto" value="<?php echo esc_attr( !empty($_GET["dto"]) ? $_GET["dto"] : '' ); ?>" /> &nbsp; &nbsp; &nbsp; </nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -180 +180 @@
+ // FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
  <input type="hidden" name="search" value="<?php echo esc_attr( !empty($_GET["search"]) ? $_GET["search"] : '' ); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -181 +181 @@
+ // FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
  <input type="hidden" id="dfrom" name="dfrom" value="<?php echo esc_attr( !empty($_GET["dfrom"]) ? $_GET["dfrom"] : '' ); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -182 +182 @@
- <input type="hidden" id="dto" name="dto" value="<?php echo esc_attr( !empty($_GET["dto"]) ? $_GET["dto"] : '' ); ?>" />    
+ // FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
+ <input type="hidden" id="dto" name="dto" value="<?php echo esc_attr( !empty($_GET["dto"]) ? $_GET["dto"] : '' ); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -202 +202 @@
+   // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
    Report of values for: <em><?php echo esc_html($this->get_form_field_label($_GET["field"],$form)); ?></em>
```

### ⚫ XSS — `cp_admin_int_edition.inc.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp_admin_int_edition.inc.php
+++ b/cp_admin_int_edition.inc.php
@@ -34 +34 @@
+// FIX: esc_html( $_GET["item"] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="cfwpp_edit" type="hidden" value="<?php echo esc_attr($_GET["item"]); ?>" />
```

---

```
======================================
Round Summary

Target:          cp-polls
Version:         1.0.85
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      34  FalsePositives(x-verified): 19
Root Cause:      echo paginate_links(  array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
