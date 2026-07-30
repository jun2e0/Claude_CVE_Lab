# Vulnerability Scan Report — `centous-integration-for-contact-form-7-and-brevo` v1.1.0

- Generated: 2026-07-30 01:15:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `746236667dc7c2653245f8a7c7a064fe8bff86e64016ae96877eac9c64cac2b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 11 |

## Cross-verified false positives

### ⚫ XSS — `includes/admin/pages/edit-feed.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/edit-feed.php
+++ b/includes/admin/pages/edit-feed.php
@@ -89 +89 @@
-					<input type="hidden" id="cf7brevo_feed_id" name="cf7brevo_feed_id" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_GET['feed_id']))); // phpcs:ignore 
+					// FIX: esc_html( $_GET['feed_id'] )   /* or esc_attr / wp_kses_post depending on context */
+					<input type="hidden" id="cf7brevo_feed_id" name="cf7brevo_feed_id" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_GET['feed_id']))); // phpcs:ignore
```

### ⚫ XSS — `includes/admin/pages/view-log.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -86 +86 @@
+                        // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                         <?php echo esc_html__('Form Entry # ', 'centous-integration-for-contact-form-7-and-brevo') . esc_html($logs_data->id); ?>
```

### ⚫ XSS — `includes/admin/pages/view-log.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -105 +105 @@
+                                        // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                                         <span><?php echo esc_html(cf7brevo_get_record_id_from_response($logs_data->response_data)); ?>
```

### ⚫ XSS — `includes/admin/pages/view-log.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -106 +106 @@
+                                            // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                                             <a href="<?php echo esc_url( cf7brevo_get_record_url_from_response($logs_data->response_data) ); ?>"
```

### ⚫ XSS — `includes/admin/pages/view-log.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -116 +116 @@
+                                    // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                                     <span><?php echo esc_html(cf7brevo_format_date($logs_data->created_at)); ?></span>
```

### ⚫ XSS — `includes/admin/pages/view-log.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -155 +155 @@
+                    // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" id="brevo-entry-id" name="brevo-entry-id" value="<?php echo esc_attr( $logs_data->id ); ?>">
```

### ⚫ XSS — `includes/admin/pages/view-log.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -156 +156 @@
+                    // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" id="brevo-note-id" name="brevo-note-id" value="<?php echo esc_attr( $logs_data->brevo_note_id ); ?>">
```

### ⚫ XSS — `includes/admin/pages/view-log.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -179 +179 @@
+                                // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                                 <p class="note-text"><?php echo nl2br( esc_html( $logs_data->brevo_note ) ); ?></p>
```

### ⚫ XSS — `includes/admin/pages/view-log.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -229 +229 @@
+                        // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                         data-log-id="<?php echo esc_attr( $logs_data->id ); ?>"><?php echo esc_html__('Delete Log', 'centous-integration-for-contact-form-7-and-brevo'); ?></button>
```

### ⚫ XSS — `includes/admin/pages/view-log.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -264 +264 @@
+                                    // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                                     echo esc_html($logs_data->source);
```

### ⚫ XSS — `includes/admin/pages/view-log.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/view-log.php
+++ b/includes/admin/pages/view-log.php
@@ -280 +280 @@
+                            // FIX: esc_html( $logs_data )   /* or esc_attr / wp_kses_post depending on context */
                             <p><?php echo esc_html($logs_data->message); ?></p>
```

---

```
======================================
Round Summary

Target:          centous-integration-for-contact-form-7-and-brevo
Version:         1.1.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 11
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
