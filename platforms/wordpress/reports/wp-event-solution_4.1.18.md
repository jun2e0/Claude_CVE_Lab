# Vulnerability Scan Report — `wp-event-solution` v4.1.18

- Generated: 2026-07-22 10:07:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `42914e831eee825a2f5045ae1388b5b473a33f9039631903d24ec7eaec6598f0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `core/calendar/iCalender/download-ics.php:57` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/calendar/iCalender/download-ics.php
+++ b/core/calendar/iCalender/download-ics.php
@@ -57 +57 @@
+// FIX: esc_html( $ics )   /* or esc_attr / wp_kses_post depending on context */
 echo $ics; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Raw iCalendar format output sent with text/calendar headers; HTML escaping would corrupt the .ics file.
```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/notice.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:etn_notices`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/event/purchase-form/template/form-template.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/event/purchase-form/template/form-template.php
+++ b/templates/event/purchase-form/template/form-template.php
@@ -31 +31 @@
+    // FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
     <input name="specific_lang" type="hidden" value="<?php echo isset( $_GET['lang'] ) ? esc_html( sanitize_text_field( wp_unslash( $_GET['lang'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- lang param for WPML/Polylang multilingual ticket forms; passed through esc_html() for output. ?>" />
```

### ⚫ XSS — `templates/event/purchase-form/template/variable-ticket-form-template.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/event/purchase-form/template/variable-ticket-form-template.php
+++ b/templates/event/purchase-form/template/variable-ticket-form-template.php
@@ -40 +40 @@
+			// FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
 			value="<?php echo isset( $_GET['lang'] ) ? esc_html( sanitize_text_field( wp_unslash( $_GET['lang'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- lang param for WPML/Polylang multilingual ticket forms; output escaped via esc_html(). ?>"/>
```

---

```
======================================
Round Summary

Target:          wp-event-solution
Version:         4.1.18
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo $ics; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- R
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
