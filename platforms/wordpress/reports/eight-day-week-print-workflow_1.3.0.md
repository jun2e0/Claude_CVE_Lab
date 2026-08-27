# Vulnerability Scan Report — `eight-day-week-print-workflow` v1.3.0

- Generated: 2026-08-27 01:16:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7312c144b40938c8795bb8b3c447f1a92a9695aa59fb6362d7ee61f0fe39b3f8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/functions/user-roles.php:254` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/functions/user-roles.php
+++ b/includes/functions/user-roles.php
@@ -254 +254 @@
+	// FIX: esc_html( $_GET['pp-print-role'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( ! isset( $_GET['pp-print-role'] ) || ! isset( $_GET['pp-print-role2'] ) ) {
```

### 🟠 XSS — `includes/functions/user-roles.php:259` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/functions/user-roles.php
+++ b/includes/functions/user-roles.php
@@ -259 +259 @@
+	// FIX: esc_html( $_GET['pp-print-role'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( -1 === $_GET['pp-print-role'] && -1 === $_GET['pp-print-role2'] ) {
```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/functions/plugins/article-export.php:82` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler export_articles is [NO-GUARD | HIGH] with guard=wp_ajax_pp-article-export and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/functions/plugins/issue-status.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions/plugins/issue-status.php
+++ b/includes/functions/plugins/issue-status.php
@@ -139 +139 @@
+			// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option value="' . esc_attr( $term->slug ) . '"' . selected( isset( $_GET[ $tax_slug ] ) ? sanitize_text_field( wp_unslash( $_GET[ $tax_slug ] ) ) : '', $term->slug ) . '>' . esc_html( $term->name ) . '</option>';
```

### ⚫ XSS — `includes/functions/print-issue.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions/print-issue.php
+++ b/includes/functions/print-issue.php
@@ -96 +96 @@
+		// FIX: esc_html( $_GET['revision'] )   /* or esc_attr / wp_kses_post depending on context */
 		5  => isset( $_GET['revision'] ) ? sprintf( __( 'Print Issue restored to revision from %s', 'eight-day-week-print-workflow' ), wp_post_revision_title( absint( wp_unslash( $_GET['revision'] ) ), false ) ) : false, // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Handled by WP Core.
```

### ⚫ XSS — `includes/functions/user-roles.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions/user-roles.php
+++ b/includes/functions/user-roles.php
@@ -273 +273 @@
+	// FIX: esc_html( $new_role )   /* or esc_attr / wp_kses_post depending on context */
 	$new_role = -1 !== $_GET['pp-print-role'] ? sanitize_text_field( wp_unslash( $_GET['pp-print-role'] ) ) : sanitize_text_field( wp_unslash( $_GET['pp-print-role2'] ) );
```

---

```
======================================
Round Summary

Target:          eight-day-week-print-workflow
Version:         1.3.0
Finding:         xss via print
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      if ( ! isset( $_GET['pp-print-role'] ) || ! isset( $_GET['pp-print-role2'] ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
