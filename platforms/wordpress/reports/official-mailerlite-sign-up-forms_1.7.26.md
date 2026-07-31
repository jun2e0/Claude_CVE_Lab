# Vulnerability Scan Report — `official-mailerlite-sign-up-forms` v1.7.26

- Generated: 2026-07-31 07:24:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `efe3b223606f73a6ac5cfd86fcfc545dc5a25c8de85e16d64ef96e03af60d4fa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 8 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `src/Admin/Settings.php:94` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Admin/Settings.php
+++ b/src/Admin/Settings.php
@@ -94 +94 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'account_id', $response->id );
```

### 🔵 OPTIONS_WRITE — `src/Admin/Settings.php:54` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Settings.php
+++ b/src/Admin/Settings.php
@@ -54 +54 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mailerlite_api_key', $key );
```

### 🔵 OPTIONS_WRITE — `src/Admin/Settings.php:89` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Settings.php
+++ b/src/Admin/Settings.php
@@ -89 +89 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'mailerlite_api_key', $key );
```

## Cross-verified false positives

### ⚫ XSS — `src/Admin/Settings.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Settings.php
+++ b/src/Admin/Settings.php
@@ -82 +82 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<div class="%1$s"><p>%2$s</p></div>', esc_attr( $class ), $message );
```

### ⚫ DESERIALIZE — `src/Controllers/AdminController.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/AdminController.php
+++ b/src/Controllers/AdminController.php
@@ -118 +118 @@
+// FIX: json_decode($form) OR unserialize($form, ['allowed_classes' => false])
 $form->data = unserialize( $form->data );
```

### ⚫ DESERIALIZE — `src/Controllers/AdminController.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Controllers/AdminController.php
+++ b/src/Controllers/AdminController.php
@@ -452 +452 @@
+// FIX: json_decode($form) OR unserialize($form, ['allowed_classes' => false])
 $form->data = unserialize($form->data);
```

### ⚫ DESERIALIZE — `src/Modules/Form.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Modules/Form.php
+++ b/src/Modules/Form.php
@@ -109 +109 @@
+// FIX: json_decode($form) OR unserialize($form, ['allowed_classes' => false])
 $form->data = unserialize( $form->data );
```

### ⚫ DESERIALIZE — `src/Modules/Shortcode.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Modules/Shortcode.php
+++ b/src/Modules/Shortcode.php
@@ -150 +150 @@
+// FIX: json_decode($form_data) OR unserialize($form_data, ['allowed_classes' => false])
 $form_data = unserialize( $form->data );
```

### ⚫ XSS — `src/Helper.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Helper.php
+++ b/src/Helper.php
@@ -116 +116 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 var ml_account = ml('accounts', '<?php echo get_option( 'account_id' ); ?>', '<?php echo get_option( 'account_subdomain' ); ?>', 'load');
```

### ⚫ XSS — `src/Helper.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Helper.php
+++ b/src/Helper.php
@@ -144 +144 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 ml('account', '<?php echo get_option('account_id'); ?>');
```

### ⚫ XSS — `src/Views/EmbeddedForm.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Views/EmbeddedForm.php
+++ b/src/Views/EmbeddedForm.php
@@ -36 +36 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 data-account="<?php echo get_option('account_id') . ':' . get_option('account_subdomain'); ?>"
```

---

```
======================================
Round Summary

Target:          official-mailerlite-sign-up-forms
Version:         1.7.26
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 8
Root Cause:      update_option( 'account_id', $response->id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
