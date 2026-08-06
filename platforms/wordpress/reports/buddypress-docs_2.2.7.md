# Vulnerability Scan Report — `buddypress-docs` v2.2.7

- Generated: 2026-08-06 01:03:30Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `3020d846bfc1b3baddd84f4990c47f9f362b173a374211156105c16498eaf503`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/addon-folders.php:1812` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/addon-folders.php
+++ b/includes/addon-folders.php
@@ -1812 +1812 @@
+			// FIX: use an allowlist; validate_file($group_id) and restrict to a known base dir
 			'include'      => $group_id,
```

### 🟠 XSS — `includes/templatetags.php:845` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/templatetags.php
+++ b/includes/templatetags.php
@@ -845 +845 @@
+	// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 	echo apply_filters( 'bp_docs_is_current_orderby', $class, $is_current_orderby, $current_orderby );
```

### 🟡 LFI — `includes/attachments.php:139` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/attachments.php
+++ b/includes/attachments.php
@@ -139 +139 @@
+// FIX: use an allowlist; validate_file($filepath) and restrict to a known base dir
 readfile( $filepath );
```

### 🟢 XSS — `includes/addon-folders.php:1830` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/addon-folders.php
+++ b/includes/addon-folders.php
@@ -1830 +1830 @@
+// FIX: esc_html( $r['echo'] )   /* or esc_attr / wp_kses_post depending on context */
 if ( false === $r['echo'] ) {
```

### 🟢 XSS — `includes/addon-folders.php:1834` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/addon-folders.php
+++ b/includes/addon-folders.php
@@ -1834 +1834 @@
+// FIX: esc_html( $type_selector )   /* or esc_attr / wp_kses_post depending on context */
 echo $type_selector;
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/edit-lock.php:326` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:add_edit_lock`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax bp_docs_add_edit_lock_cb() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/admin.php:302` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_items reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/attachments.php:960` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=bp_docs_attachment_protection, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/addon-taxonomy.php:535` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addon-taxonomy.php
+++ b/includes/addon-taxonomy.php
@@ -535 +535 @@
+	// FIX: esc_html( $tax_name )   /* or esc_attr / wp_kses_post depending on context */
 	<textarea name="<?php echo esc_attr( $tax_name ); ?>" class="the-tags" id="tax-input-<?php echo esc_attr( $tax_name ); ?>"><?php echo esc_textarea( $terms ); ?></textarea>
```

### ⚫ XSS — `includes/attachments.php:636` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/attachments.php
+++ b/includes/attachments.php
@@ -636 +636 @@
+			// FIX: esc_html( $form_action )   /* or esc_attr / wp_kses_post depending on context */
 			<form method="get" action="<?php echo esc_attr( $form_action ); ?>">
```

### ⚫ XSS — `includes/attachments.php:885` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/attachments.php
+++ b/includes/attachments.php
@@ -885 +885 @@
+			// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 			<p><a href="<?php echo esc_url( $dismiss_url ); ?>"><?php esc_html_e( 'Dismiss this message', 'buddypress-docs' ) ?></a></p>
```

### ⚫ XSS — `includes/templatetags.php:2468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/templatetags.php
+++ b/includes/templatetags.php
@@ -2468 +2468 @@
+	// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_attr( apply_filters( 'bp_docs_toggleable_open_or_closed_class', $class, $context ) );
```

---

```
======================================
Round Summary

Target:          buddypress-docs
Version:         2.2.7
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 4
Root Cause:      'include'      => $group_id,
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
