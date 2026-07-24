# Vulnerability Scan Report — `simply-schedule-appointments` v1.6.12.13

- Generated: 2026-07-24 11:03:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a4358ff3728d33d4ae263003f2b2f1c24fd8643fc2a90f25bdcad466750cdf2b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### ⚪ XSS — `booking-app-new/iframe-inner.php:461` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/booking-app-new/iframe-inner.php
+++ b/booking-app-new/iframe-inner.php
@@ -461 +461 @@
+    // FIX: esc_html( $_GET['defer'] )   /* or esc_attr / wp_kses_post depending on context */
     var ssa_defer_init = <?php echo ! empty( $_GET['defer'] ) ? 'true' : 'false'; ?>;
```

### ⚪ XSS — `booking-app-new/iframe-inner.php:462` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/booking-app-new/iframe-inner.php
+++ b/booking-app-new/iframe-inner.php
@@ -462 +462 @@
+    // FIX: esc_html( $_GET['hide_header'] )   /* or esc_attr / wp_kses_post depending on context */
     var ssa_hide_header = <?php echo ! empty( $_GET['hide_header'] ) ? 'true' : 'false'; ?>;
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-paypal-ipn-listener.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-paypal-ipn-listener.php
+++ b/includes/class-paypal-ipn-listener.php
@@ -274 +274 @@
+				// FIX: use an allowlist; validate_file($encoded_data) and restrict to a known base dir
 				$encoded_data .= '&'.file_get_contents('php://input');
```

### ⚫ XSS — `booking-app-new/iframe-inner.php:456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/booking-app-new/iframe-inner.php
+++ b/booking-app-new/iframe-inner.php
@@ -456 +456 @@
+    // FIX: esc_html( $_GET['token'] )   /* or esc_attr / wp_kses_post depending on context */
     var ssa_token = '<?php echo isset( $_GET['token'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['token'] ) ) ) : '' ?>'
```

### ⚫ XSS — `booking-app-new/iframe-inner.php:457` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/booking-app-new/iframe-inner.php
+++ b/booking-app-new/iframe-inner.php
@@ -457 +457 @@
+    // FIX: esc_html( $_GET['redirect_post_id'] )   /* or esc_attr / wp_kses_post depending on context */
     var ssa_embed_settings = <?php echo json_encode(array("redirect_post_id" => isset($_GET['redirect_post_id'])? sanitize_text_field( wp_unslash( $_GET['redirect_post_id'] ) ): '', "redirect_url" => isset($_GET['redirect_post_id'])? get_permalink(sanitize_text_field( wp_unslash( $_GET['redirect_post_id'] ) )): '')); ?>;
```

---

```
======================================
Round Summary

Target:          simply-schedule-appointments
Version:         1.6.12.13
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      var ssa_defer_init = <?php echo ! empty( $_GET['defer'] ) ? 'true' : 'false'; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
