# Vulnerability Scan Report — `another-mailchimp-widget` v2.1.0

- Generated: 2026-07-27 13:21:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `178ea8ea8f2178632286802f57570eb4d721bf568b0409e8463182a32466d177`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `lib/an_widget_mailchimp.class.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/an_widget_mailchimp.class.php
+++ b/lib/an_widget_mailchimp.class.php
@@ -82 +82 @@
+			// FIX: esc_html( $_SERVER[ 'REQUEST_URI' ] )   /* or esc_attr / wp_kses_post depending on context */
 			<form action="<?php echo esc_url( sanitize_text_field( wp_unslash( $_SERVER[ 'REQUEST_URI' ] ) ) ); ?>"
```

### ⚫ XSS — `shortcodes/items/an_shortcode_mailchimp_class.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/items/an_shortcode_mailchimp_class.php
+++ b/shortcodes/items/an_shortcode_mailchimp_class.php
@@ -72 +72 @@
+				// FIX: esc_html( $_SERVER[ 'REQUEST_URI' ] )   /* or esc_attr / wp_kses_post depending on context */
 				<form action="<?php echo esc_url( sanitize_text_field( wp_unslash( $_SERVER[ 'REQUEST_URI' ] ) ) ); ?>"
```

---

```
======================================
Round Summary

Target:          another-mailchimp-widget
Version:         2.1.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
