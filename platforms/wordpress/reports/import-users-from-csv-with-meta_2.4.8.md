# Vulnerability Scan Report — `import-users-from-csv-with-meta` v2.4.8

- Generated: 2026-07-30 10:28:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f6993523569265dafbbfd8da1a68a0b622e5efb4d1b509fafa6c884ff9ce0baf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 6 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 9 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 XSS — `classes/email-templates.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/email-templates.php
+++ b/classes/email-templates.php
@@ -139 +139 @@
+// FIX: esc_html( $email_template_attachment_id )   /* or esc_attr / wp_kses_post depending on context */
 <input type="url" class="large-text" name="email_template_attachment_file" id="email_template_attachment_file" value="<?php echo wp_get_attachment_url( $email_template_attachment_id ); ?>" readonly/><br>
```

### 🔵 OPTIONS_WRITE — `classes/email-templates.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/email-templates.php
+++ b/classes/email-templates.php
@@ -96 +96 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'acui_enable_email_templates', ( $_POST[ 'enable' ] == "true" ) );
```

### 🔵 PRIVILEGE_ESCALATION — `classes/export.php:335` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `set_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches set_role, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/export.php
+++ b/classes/export.php
@@ -335 +335 @@
+		// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 		$exporter->set_role( isset( $_POST['role'] ) ? array_map( 'sanitize_text_field', $role ) : '' );
```

### 🔵 FILE_UPLOAD — `classes/import.php:939` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -939 +939 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 move_uploaded_file( $_FILES['uploadfile']['tmp_name'], $file );
```

### 🔵 LFI — `classes/import.php:959` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -959 +959 @@
+            // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
             $handle = fopen( $file, "r" );
```

### 🔵 PATH_TRAVERSAL — `classes/import.php:1034` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -1034 +1034 @@
+                // FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
                 @unlink( $file );
```

### 🔵 FILE_DELETE — `classes/import.php:1034` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -1034 +1034 @@
+                // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
                 @unlink( $file );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/cron.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:acui_fire_cron_no_session`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_fire_cron_no_session() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/email-options.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:acui_mail_options_remove_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_remove_attachment() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/import.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -232 +232 @@
+                // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<li><a class="' . esc_attr( $class ) . '" href="' . esc_url( '?page=acui&tab=' . $tab ) . '">' . esc_html( $name ) . '</a></li>';
```

### ⚫ XSS — `classes/import.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -263 +263 @@
+                // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<li><a class="' . esc_attr( $class ) . '" href="' . esc_url( '?page=acui&tab=' . $tab ) . '">' . esc_html( $name ) . '</a></li>';
```

### ⚫ XSS — `classes/import.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -276 +276 @@
+                // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<li><a class="' . esc_attr( $class ) . '" href="' . esc_url( '?page=acui&tab=' . $tab ) . '">' . esc_html( $name ) . '</a></li>';
```

---

```
======================================
Round Summary

Target:          import-users-from-csv-with-meta
Version:         2.4.8
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 3
Root Cause:      <input type="url" class="large-text" name="email_template_attachment_file" id="e
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
