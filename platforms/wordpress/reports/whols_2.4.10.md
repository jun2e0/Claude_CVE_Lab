# Vulnerability Scan Report — `whols` v2.4.10

- Generated: 2026-07-27 10:03:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b6a20033b5990a3e8d4cc5fabb3218ff54e2e3e720d71db7aa77097f6faec5a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/ajax-actions.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ajax-actions.php
+++ b/includes/ajax-actions.php
@@ -63 +63 @@
+// FIX: esc_html( $posted_data )   /* or esc_attr / wp_kses_post depending on context */
 echo whols_get_user_reg_validation_status( $posted_data ); // @phpcs:ignore
```

### 🟡 XSS — `includes/Manage_Order.php:63` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Manage_Order.php
+++ b/includes/Manage_Order.php
@@ -63 +63 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<option value="%s" %s>%s</option>',
```

### 🟡 XSS — `includes/Manage_Order.php:73` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Manage_Order.php
+++ b/includes/Manage_Order.php
@@ -73 +73 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<option value="%s" %s>%s</option>',
```

### 🟢 RCE — `includes/Admin/csf-settings-custom/classes/admin-options.class.php:289` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Admin/csf-settings-custom/classes/admin-options.class.php
+++ b/includes/Admin/csf-settings-custom/classes/admin-options.class.php
@@ -289 +289 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/Admin/csf-settings-custom/classes/admin-options.class.php:300` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Admin/csf-settings-custom/classes/admin-options.class.php
+++ b/includes/Admin/csf-settings-custom/classes/admin-options.class.php
@@ -300 +300 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/Admin/csf-settings-custom/classes/metabox-options.class.php:338` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Admin/csf-settings-custom/classes/metabox-options.class.php
+++ b/includes/Admin/csf-settings-custom/classes/metabox-options.class.php
@@ -338 +338 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/Admin/csf-settings-custom/classes/metabox-options.class.php:349` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Admin/csf-settings-custom/classes/metabox-options.class.php
+++ b/includes/Admin/csf-settings-custom/classes/metabox-options.class.php
@@ -349 +349 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/Admin/csf-settings-custom/classes/taxonomy-options.class.php:195` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Admin/csf-settings-custom/classes/taxonomy-options.class.php
+++ b/includes/Admin/csf-settings-custom/classes/taxonomy-options.class.php
@@ -195 +195 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/Admin/csf-settings-custom/classes/taxonomy-options.class.php:206` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Admin/csf-settings-custom/classes/taxonomy-options.class.php
+++ b/includes/Admin/csf-settings-custom/classes/taxonomy-options.class.php
@@ -206 +206 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax-actions.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:whols_ajax_user_register`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler whols_ajax_user_register() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['whols_register_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax-actions.php:117` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:whols_ajax_user_register`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax whols_ajax_user_register() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/save-order-list/class-save-order-list.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:whols_save_order_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax save_order_list() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/save-order-list/class-save-order-list.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:whols_delete_saved_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax delete_saved_list() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/csf-settings-custom/functions/actions.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:csf-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax csf_import_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/csf-settings-custom/functions/actions.php:150` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:csf-reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax csf_reset_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/request-a-quote/html-modal.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/request-a-quote/html-modal.php
+++ b/includes/request-a-quote/html-modal.php
@@ -78 +78 @@
+                // FIX: esc_html( $posted_data['location'] )   /* or esc_attr / wp_kses_post depending on context */
                 <button type="submit" data-location="<?php echo esc_attr($posted_data['location']); ?>"><?php echo wp_kses_post($submit_button_label); ?></button>
```

---

```
======================================
Round Summary

Target:          whols
Version:         2.4.10
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 1
Root Cause:      echo whols_get_user_reg_validation_status( $posted_data ); // @phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
