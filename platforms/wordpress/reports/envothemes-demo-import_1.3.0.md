# Vulnerability Scan Report — `envothemes-demo-import` v1.3.0

- Generated: 2026-08-11 01:59:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a13e762ec3739aaed7054a8689678ff78cfe79a88ff6ebbf9a42d73bfdf6073c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/notify/notify.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/notify/notify.php
+++ b/includes/notify/notify.php
@@ -72 +72 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url ?>">
```

### 🟠 XSS — `includes/notify/notify.php:78` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/notify/notify.php
+++ b/includes/notify/notify.php
@@ -78 +78 @@
+// FIX: esc_html( $later_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $later_url ?>">
```

### 🟠 XSS — `includes/notify/notify.php:90` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/notify/notify.php
+++ b/includes/notify/notify.php
@@ -90 +90 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url ?>">
```

### 🟠 XSS — `includes/notify/notify.php:188` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/notify/notify.php
+++ b/includes/notify/notify.php
@@ -188 +188 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url ?>">
```

### 🟠 XSS — `includes/notify/notify.php:280` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/notify/notify.php
+++ b/includes/notify/notify.php
@@ -280 +280 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url ?>">
```

### 🟠 PRIVILEGE_ESCALATION — `includes/panel/classes/importers/class-wordpress-importer.php:398` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_user_role with no sanitizer/guard on the path. Dataflow: PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/includes/panel/classes/importers/class-wordpress-importer.php
+++ b/includes/panel/classes/importers/class-wordpress-importer.php
@@ -398 +398 @@
+					// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 					$user_id = wp_insert_user( $user_data );
```

### 🟠 XSS — `includes/panel/classes/importers/class-wordpress-importer.php:408` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/panel/classes/importers/class-wordpress-importer.php
+++ b/includes/panel/classes/importers/class-wordpress-importer.php
@@ -408 +408 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . $user_id->get_error_message();
```

### 🟢 XSS — `includes/wizard/wizard.php:521` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/wizard/wizard.php
+++ b/includes/wizard/wizard.php
@@ -521 +521 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 <img  src="<?php echo $url; ?>"  width="115px" height="115px" id="envo-logo-img" style="display:<?php echo $display; ?>;"/>
```

### 🟢 XSS — `includes/wizard/wizard.php:534` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/wizard/wizard.php
+++ b/includes/wizard/wizard.php
@@ -534 +534 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="envo-site-title" id="envo-site-title" class="envo-input" value="<?php echo get_option("blogname"); ?>">
```

### 🟢 XSS — `includes/wizard/wizard.php:540` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/wizard/wizard.php
+++ b/includes/wizard/wizard.php
@@ -540 +540 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="envo-tagline" id="envo-tagline" class="envo-input" value="<?php echo get_option("blogdescription"); ?>">
```

### 🟢 XSS — `includes/wizard/wizard.php:562` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/wizard/wizard.php
+++ b/includes/wizard/wizard.php
@@ -562 +562 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 <img src="<?php echo $url; ?>" width="115px" height="115px" id="envo-favicon-img" style="display:<?php echo $display; ?>;"/>
```

### 🔵 OPTIONS_WRITE — `includes/wizard/wizard.php:592` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wizard/wizard.php
+++ b/includes/wizard/wizard.php
@@ -592 +592 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option('blogname', $_POST['envo-site-title']);
```

### 🔵 OPTIONS_WRITE — `includes/wizard/wizard.php:595` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wizard/wizard.php
+++ b/includes/wizard/wizard.php
@@ -595 +595 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option('blogdescription', $_POST['envo-tagline']);
```

### 🔵 OPTIONS_WRITE — `includes/wizard/wizard.php:598` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wizard/wizard.php
+++ b/includes/wizard/wizard.php
@@ -598 +598 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option('site_icon', $_POST['envo-favicon']);
```

## Cross-verified false positives

### ⚫ XSS — `includes/wizard/classes/WizardAjax.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wizard/classes/WizardAjax.php
+++ b/includes/wizard/classes/WizardAjax.php
@@ -44 +44 @@
+            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
             <h2 class="title"><?php echo sprintf(esc_html__('Import the %1$s demo', 'envothemes-demo-import'), esc_attr($demos[$demo]['demo_name'])); ?></h2>
```

### ⚫ XSS — `includes/wizard/classes/WizardAjax.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wizard/classes/WizardAjax.php
+++ b/includes/wizard/classes/WizardAjax.php
@@ -73 +73 @@
+            // FIX: esc_html( $demo )   /* or esc_attr / wp_kses_post depending on context */
             <input id="envo_import_demo" type="hidden" name="envo_import_demo" value="<?php echo esc_attr($demo); ?>" />
```

---

```
======================================
Round Summary

Target:          envothemes-demo-import
Version:         1.3.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 2
Root Cause:      <a href="<?php echo $dismiss_url ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
