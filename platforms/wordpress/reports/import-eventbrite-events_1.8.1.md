# Vulnerability Scan Report — `import-eventbrite-events` v1.8.1

- Generated: 2026-07-24 18:27:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe516f66b1cc6a0f9dc8ec5a9c9c45ff7c7fe355496ae93b542a9446e26a4b9f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-import-eventbrite-events-common.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-import-eventbrite-events-common.php
+++ b/includes/class-import-eventbrite-events-common.php
@@ -98 +98 @@
+				// FIX: esc_html( $taxo_cats )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" id="iee_taxo_cats" value="<?php echo esc_attr( $taxo_cats ); ?>" />
```

### ⚫ XSS — `includes/class-import-eventbrite-events-common.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-import-eventbrite-events-common.php
+++ b/includes/class-import-eventbrite-events-common.php
@@ -99 +99 @@
+				// FIX: esc_html( $taxo_tags )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" id="iee_taxo_tags" value="<?php echo esc_attr( $taxo_tags ); ?>" />
```

### ⚫ XSS — `includes/class-import-eventbrite-events-common.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-import-eventbrite-events-common.php
+++ b/includes/class-import-eventbrite-events-common.php
@@ -151 +151 @@
+					// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_attr( $term->term_id ); ?>" <?php if ( in_array( $term->term_id, $taxo_cats ) ) { echo 'selected="selected"'; } ?> >
```

### ⚫ XSS — `templates/admin/import-eventbrite-events-history.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/import-eventbrite-events-history.php
+++ b/templates/admin/import-eventbrite-events-history.php
@@ -16 +16 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo isset( $_REQUEST['page'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) ) : 'eventbrite_event'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended  ?>" />
```

### ⚫ XSS — `templates/admin/import-eventbrite-events-history.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/import-eventbrite-events-history.php
+++ b/templates/admin/import-eventbrite-events-history.php
@@ -17 +17 @@
+				// FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="tab" value="<?php echo isset( $_REQUEST['tab'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['tab'] ) ) ) : 'history'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>" />
```

---

```
======================================
Round Summary

Target:          import-eventbrite-events
Version:         1.8.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
