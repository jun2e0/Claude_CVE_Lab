# Vulnerability Scan Report — `import-users-from-csv-with-meta` v2.4.5

- Generated: 2026-07-24 11:06:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `00e127ce51e53438f26b59a37bb175c29b943a45f8ca78724cfe473e7915a834`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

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

### 🔵 FILE_UPLOAD — `classes/import.php:933` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -933 +933 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 move_uploaded_file( $_FILES['uploadfile']['tmp_name'], $file );
```

### 🔵 LFI — `classes/import.php:953` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -953 +953 @@
+            // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
             $handle = fopen( $file, "r" );
```

### 🔵 PATH_TRAVERSAL — `classes/import.php:1028` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/import.php
+++ b/classes/import.php
@@ -1028 +1028 @@
+                // FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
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
Version:         2.4.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 3
Root Cause:      <input type="url" class="large-text" name="email_template_attachment_file" id="e
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
