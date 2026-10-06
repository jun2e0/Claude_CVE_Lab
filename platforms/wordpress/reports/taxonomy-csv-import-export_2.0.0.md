# Vulnerability Scan Report — `taxonomy-csv-import-export` v2.0.0

- Generated: 2026-10-06 06:26:20Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c0509faeeaee57f2848af82d6920dfbf62f1e72d162c4321ed145a1f284255a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/class-addon-settings.php:41` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $enabled)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-addon-settings.php
+++ b/includes/class-addon-settings.php
@@ -41 +41 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OPTION, $settings, false );
```

### 🔵 XSS — `includes/menu.php:429` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/menu.php
+++ b/includes/menu.php
@@ -429 +429 @@
+					// FIX: esc_html( $show_preview )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo ! $show_preview ? 'style="display:none;"' : ''; ?>
```

### 🔶 PHP_OBJECT_INJECTION — `includes/term-custom-links.php:175` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/import-processor.php:14` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler run_import is [NO-GUARD | HIGH] with guard=wp_ajax_academy_run_import and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/menu.php:1311` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/menu.php
+++ b/includes/menu.php
@@ -1311 +1311 @@
+				// FIX: esc_html( $notice )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="notice <?php echo esc_attr( in_array( $notice, array( 'updated', 'deleted', 'bulk_deleted' ), true ) ? 'notice-success' : 'notice-error' ); ?> is-dismissible"><p><?php echo esc_html( $messages[ $notice ] ); ?><?php if ( in_array( $notice, array( 'bulk_deleted', 'bulk_partial' ), true ) ) : ?> <?php echo esc_html( sprintf( /* translators: 1: deleted terms, 2: selected terms. */ __( '%1$d of %2$d deleted.', 'taxonomy-csv-import-export' ), isset( $_GET['deleted_count'] ) ? absint( $_GET['deleted_count'] ) : 0, isset( $_GET['requested_count'] ) ? absint( $_GET['requested_count'] ) : 0 ) ); ?><?php endif; ?></p></div>
```

---

```
======================================
Round Summary

Target:          taxonomy-csv-import-export
Version:         2.0.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      update_option( self::OPTION, $settings, false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
