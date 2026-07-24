# Vulnerability Scan Report — `admin-site-enhancements` v8.9.0

- Generated: 2026-07-24 15:54:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ade2bc915187863dd113c805100beb81fd7c3abaacfce7584244bf870829c21`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `classes/class-svg-upload.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-svg-upload.php
+++ b/classes/class-svg-upload.php
@@ -268 +268 @@
+            // FIX: esc_html( $attachment_id )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_url( wp_get_attachment_url( $attachment_id ) );
```

### ⚫ XSS — `includes/password-protected-login.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/password-protected-login.php
+++ b/includes/password-protected-login.php
@@ -92 +92 @@
+// FIX: esc_html( $_REQUEST['source'] )   /* or esc_attr / wp_kses_post depending on context */
 echo esc_attr( ( !empty( $_REQUEST['source'] ) ? $_REQUEST['source'] : '' ) );
```

---

```
======================================
Round Summary

Target:          admin-site-enhancements
Version:         8.9.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
