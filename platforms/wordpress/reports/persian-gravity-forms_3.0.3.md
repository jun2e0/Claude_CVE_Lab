# Vulnerability Scan Report — `persian-gravity-forms` v3.0.3

- Generated: 2026-07-24 05:38:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b08ef19f5e15b184209de4e3626ec2a09f01aff1a247a2b22f0deffc8cc848f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `includes/sms/class-entry.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sms/class-entry.php
+++ b/includes/sms/class-entry.php
@@ -346 +346 @@
+			// FIX: esc_html( $variable )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html( GFCommon::replace_variables( $variable, $form, $entry, false, true, false ) );
```

### ⚫ XSS — `includes/sms/class-entry.php:348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sms/class-entry.php
+++ b/includes/sms/class-entry.php
@@ -348 +348 @@
+			// FIX: esc_html( $variable )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html( $variable );
```

---

```
======================================
Round Summary

Target:          persian-gravity-forms
Version:         3.0.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
