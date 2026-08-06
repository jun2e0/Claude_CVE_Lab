# Vulnerability Scan Report — `simple-post-notes` v1.8.1

- Generated: 2026-08-06 09:02:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5bca9a3824c1f5bc5fa08b418b477031e164ee3b2c6e59edd3da6c480067fb0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `simple-post-notes.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-post-notes.php
+++ b/simple-post-notes.php
@@ -259 +259 @@
+                // FIX: esc_html( $note )   /* or esc_attr / wp_kses_post depending on context */
                 echo nl2br(wp_kses_data($note));
```

### ⚫ XSS — `simple-post-notes.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-post-notes.php
+++ b/simple-post-notes.php
@@ -301 +301 @@
+        // FIX: esc_html( $placeholder )   /* or esc_attr / wp_kses_post depending on context */
         echo '<textarea style="display: block; width: 100%;" rows="5" name="spnote" placeholder="' . esc_attr($placeholder) . '" />' . esc_html($note) . '</textarea>';
```

---

```
======================================
Round Summary

Target:          simple-post-notes
Version:         1.8.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
