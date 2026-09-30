# Vulnerability Scan Report — `bsk-gravityforms-blacklist` v4.2

- Generated: 2026-09-30 10:59:45Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08cf6609f86214a38912f6b673ac0332f14a40123ba9c61a07a955f46411fc7e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🔶 axis_review | 6 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/dashboard/dashboard.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -177 +177 @@
+// FIX: esc_html( $current_base_page )   /* or esc_attr / wp_kses_post depending on context */
 echo '  <form id="bsk_gfblcv_lists_form_id" method="post" action="'.$current_base_page.'">';
```

### 🟠 XSS — `classes/dashboard/dashboard.php:230` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -230 +230 @@
+// FIX: esc_html( $current_base_page )   /* or esc_attr / wp_kses_post depending on context */
 echo '  <form id="bsk_gfblcv_lists_form_id" method="post" action="'.$current_base_page.'">';
```

### 🟠 XSS — `classes/dashboard/dashboard.php:282` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -282 +282 @@
+// FIX: esc_html( $current_base_page )   /* or esc_attr / wp_kses_post depending on context */
 echo '  <form id="bsk_gfblcv_lists_form_id" method="post" action="'.$current_base_page.'">';
```

### 🟠 XSS — `classes/dashboard/dashboard.php:334` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -334 +334 @@
+// FIX: esc_html( $current_base_page )   /* or esc_attr / wp_kses_post depending on context */
 echo '  <form id="bsk_gfblcv_lists_form_id" method="post" action="'.$current_base_page.'">';
```

### 🟠 XSS — `classes/dashboard/dashboard.php:386` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -386 +386 @@
+// FIX: esc_html( $current_base_page )   /* or esc_attr / wp_kses_post depending on context */
 echo '  <form id="bsk_gfblcv_lists_form_id" method="post" action="'.$current_base_page.'">';
```

### 🟠 XSS — `classes/dashboard/forminator/forminator.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/forminator/forminator.php
+++ b/classes/dashboard/forminator/forminator.php
@@ -72 +72 @@
+// FIX: esc_html( $current_base_page )   /* or esc_attr / wp_kses_post depending on context */
 echo '  <form id="bsk_gfblcv_lists_form_id" method="post" action="'.$current_base_page.'">';
```

### 🟠 SQLI — `classes/dashboard/items.php:157` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/items.php
+++ b/classes/dashboard/items.php
@@ -157 +157 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items = $wpdb->get_results($sql.$orderCase);
```

### 🟠 SQLI — `classes/dashboard/lists.php:159` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/lists.php
+++ b/classes/dashboard/lists.php
@@ -159 +159 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $lists )   /* never interpolate raw */
 $lists = $wpdb->get_results($sql.$orderCase);
```

### 🟡 XSS — `classes/dashboard/dashboard.php:168` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -168 +168 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wrap">
```

### 🟡 XSS — `classes/dashboard/dashboard.php:221` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -221 +221 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wrap">
```

### 🟡 XSS — `classes/dashboard/dashboard.php:273` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -273 +273 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wrap">
```

### 🟡 XSS — `classes/dashboard/dashboard.php:325` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -325 +325 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wrap">
```

### 🟡 XSS — `classes/dashboard/dashboard.php:377` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard.php
+++ b/classes/dashboard/dashboard.php
@@ -377 +377 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wrap">
```

### 🟡 XSS — `classes/dashboard/forminator/forminator.php:63` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/forminator/forminator.php
+++ b/classes/dashboard/forminator/forminator.php
@@ -63 +63 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wrap">
```

### 🟡 DESERIALIZE — `classes/dashboard/lists.php:175` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/lists.php
+++ b/classes/dashboard/lists.php
@@ -175 +175 @@
+// FIX: json_decode($extra_array) OR unserialize($extra_array, ['allowed_classes' => false])
 $extra_array = unserialize( $list->extra );
```

### 🟢 OPTIONS_WRITE — `classes/dashboard/dashboard-settings.php:326` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard-settings.php
+++ b/classes/dashboard/dashboard-settings.php
@@ -326 +326 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( BSK_GFBLCV_Dashboard::$_plugin_settings_option, $settings_data );
```

### 🟢 OPTIONS_WRITE — `classes/dashboard/dashboard-settings.php:442` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard-settings.php
+++ b/classes/dashboard/dashboard-settings.php
@@ -442 +442 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( BSK_GFBLCV_Dashboard::$_plugin_settings_option, $settings_data );
```

### ⚪ XSS — `classes/dashboard/dashboard-settings.php:228` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard-settings.php
+++ b/classes/dashboard/dashboard-settings.php
@@ -228 +228 @@
+                    // FIX: esc_html( $send_to )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" class="bsk-gfblcv-administrator-mails-input" name="bsk_gfblcv_administrator_mails_send_to" value="<?php echo $send_to; ?>" />
```

### ⚪ XSS — `classes/dashboard/dashboard-settings.php:241` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard-settings.php
+++ b/classes/dashboard/dashboard-settings.php
@@ -241 +241 @@
+                    // FIX: esc_html( $from_email )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" class="bsk-gfblcv-administrator-mails-input" name="bsk_gfblcv_administrator_mails_from_email" value="<?php echo $from_email; ?>" />
```

### ⚪ XSS — `classes/dashboard/dashboard-settings.php:379` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/dashboard-settings.php
+++ b/classes/dashboard/dashboard-settings.php
@@ -379 +379 @@
+                    // FIX: esc_html( $from_email )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" class="bsk-gfblcv-administrator-mails-input" name="bsk_gfblcv_sending_invitation_code_mails_from_email" value="<?php echo $from_email; ?>" />
```

### 🔶 SQL_INJECTION — `classes/dashboard/items.php:157` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $items reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/dashboard/lists.php:159` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $lists reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/dashboard/cf7/cf7.php:541` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/dashboard/cf7/cf7.php:609` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/dashboard/common.php:411` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/dashboard/common.php:462` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bsk-gravityforms-blacklist
Version:         4.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      26  FalsePositives(x-verified): 0
Root Cause:      echo '  <form id="bsk_gfblcv_lists_form_id" method="post" action="'.$current_bas
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
