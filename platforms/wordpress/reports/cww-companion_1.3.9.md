# Vulnerability Scan Report — `cww-companion` v1.3.9

- Generated: 2026-08-19 13:54:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf898f53985abb38247eb4e1266a6c42ac22c34634e87ab953a23af23a66788b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 PRIVILEGE_ESCALATION — `inc/importer/demo-importer/classes/importers/class-wordpress-importer.php:374` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_user_role with no sanitizer/guard on the path. Dataflow: PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/inc/importer/demo-importer/classes/importers/class-wordpress-importer.php
+++ b/inc/importer/demo-importer/classes/importers/class-wordpress-importer.php
@@ -374 +374 @@
+					// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 					$user_id = wp_insert_user( $user_data );
```

### 🟠 XSS — `inc/importer/demo-importer/classes/importers/class-wordpress-importer.php:384` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/importer/demo-importer/classes/importers/class-wordpress-importer.php
+++ b/inc/importer/demo-importer/classes/importers/class-wordpress-importer.php
@@ -384 +384 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . $user_id->get_error_message();
```

### 🟡 XSS — `inc/importer/demo-importer/includes/demos.php:290` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/importer/demo-importer/includes/demos.php
+++ b/inc/importer/demo-importer/includes/demos.php
@@ -290 +290 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo
```

### 🟢 OPTIONS_WRITE — `inc/importer/demo-importer/includes/demos.php:848` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/importer/demo-importer/includes/demos.php
+++ b/inc/importer/demo-importer/includes/demos.php
@@ -848 +848 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'elementor_container_width', $elementor_width );
```

### 🟢 OPTIONS_WRITE — `inc/importer/demo-importer/includes/demos.php:858` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/importer/demo-importer/includes/demos.php
+++ b/inc/importer/demo-importer/includes/demos.php
@@ -858 +858 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'page_on_front', $home_page->ID );
```

### 🟢 OPTIONS_WRITE — `inc/importer/demo-importer/includes/demos.php:862` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/importer/demo-importer/includes/demos.php
+++ b/inc/importer/demo-importer/includes/demos.php
@@ -862 +862 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'page_for_posts', $blog_page->ID );
```

### 🟢 OPTIONS_WRITE — `inc/importer/demo-importer/includes/demos.php:867` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/importer/demo-importer/includes/demos.php
+++ b/inc/importer/demo-importer/includes/demos.php
@@ -867 +867 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'posts_per_page', $posts_to_show );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/importer/demo-importer/includes/demos.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cww_ajax_import_xml`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_import_xml() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/importer/demo-importer/includes/demos.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cww_ajax_import_sliders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_import_sliders() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/importer/demo-importer/includes/demos.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cww_after_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_after_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/importer/demo-importer/classes/importers/class-theme-options-importer.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=base, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/importer/demo-importer/includes/demos.php:267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/importer/demo-importer/includes/demos.php
+++ b/inc/importer/demo-importer/includes/demos.php
@@ -267 +267 @@
+				// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 				<h2 class="title"><?php echo sprintf( esc_html__( 'Import the %1$s demo', 'cww-companion' ), esc_attr( $demo ) ); ?></h2>
```

### ⚫ XSS — `inc/importer/demo-importer/includes/demos.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/importer/demo-importer/includes/demos.php
+++ b/inc/importer/demo-importer/includes/demos.php
@@ -309 +309 @@
+				// FIX: esc_html( $demo )   /* or esc_attr / wp_kses_post depending on context */
 				<input id="cww_import_demo" type="hidden" name="cww_import_demo" value="<?php echo esc_attr( $demo ); ?>" />
```

---

```
======================================
Round Summary

Target:          cww-companion
Version:         1.3.9
Finding:         privilege_escalation via wp_insert_user_role
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 2
Root Cause:      $user_id = wp_insert_user( $user_data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
