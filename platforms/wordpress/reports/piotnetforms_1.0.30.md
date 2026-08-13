# Vulnerability Scan Report — `piotnetforms` v1.0.30

- Generated: 2026-08-13 22:24:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6d6526e639d267c5a0c39ee9a89cd0574ff8bb6f02852c42f5cde2edd8a7d91b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 4 |
| 🟣 authz_review | 4 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `inc/ajax/get-json-file.php:13` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ajax/get-json-file.php
+++ b/inc/ajax/get-json-file.php
@@ -13 +13 @@
+// FIX: use an allowlist; validate_file($storage[ $lib ]) and restrict to a known base dir
 $storage[ $lib ] = file_get_contents( $path );
```

### 🟡 LFI — `inc/ajax/save.php:37` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ajax/save.php
+++ b/inc/ajax/save.php
@@ -37 +37 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen( $upload_dir . $post_id . '.css', 'wb' );
```

### 🟡 SSRF — `inc/forms/ajax-form-builder.php:708` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/forms/ajax-form-builder.php
+++ b/inc/forms/ajax-form-builder.php
@@ -708 +708 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( replace_email_piotnetforms($form['settings']['webhooks'], $fields), $args );
```

### 🔵 LFI — `inc/settings/import-page.php:52` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings/import-page.php
+++ b/inc/settings/import-page.php
@@ -52 +52 @@
+        // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
         $file_content = file_get_contents( $_FILES['json_file']['tmp_name'] );
```

### 🔵 LFI — `inc/settings/import-page.php:56` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/settings/import-page.php
+++ b/inc/settings/import-page.php
@@ -56 +56 @@
+        // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
         $file_content = file_get_contents( __DIR__ . '/../../assets/forms/templates/' . $template );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/ajax/save-draft.php:5` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:piotnetforms_save_draft`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler piotnetforms_save_draft() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['piotnetforms_admin_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/ajax/save-draft.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:piotnetforms_save_draft`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax piotnetforms_save_draft() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/forms/ajax-form-builder.php:5` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:piotnetforms_ajax_form_builder`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler piotnetforms_ajax_form_builder() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/forms/ajax-form-builder.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:piotnetforms_ajax_form_builder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax piotnetforms_ajax_form_builder() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/widgets/field.php:3760` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-NOPRIV,FRONTEND, key=_submit_button_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/widgets/field.php:3767` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-NOPRIV,FRONTEND, key=_submit_button_id)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/forms/ajax-form-builder.php:430` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler piotnetforms_ajax_form_builder is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_piotnetforms_ajax_form_builder,wp_ajax_piotnetforms_ajax_form_builder and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/ajax/save-draft.php:8` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler piotnetforms_save_draft is [ANY-LOGGED-IN? | HIGH] with guard=piotnetforms_admin_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/settings/import-page.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings/import-page.php
+++ b/inc/settings/import-page.php
@@ -81 +81 @@
+            // FIX: esc_html( $template['filename'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<option value="' . esc_attr( $template['filename'] ) . '">' . esc_html( $template['title'] . ' || ' . $template['filename'] ) . '</option>';
```

---

```
======================================
Round Summary

Target:          piotnetforms
Version:         1.0.30
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      13  FalsePositives(x-verified): 1
Root Cause:      $storage[ $lib ] = file_get_contents( $path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
