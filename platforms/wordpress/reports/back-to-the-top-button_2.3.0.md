# Vulnerability Scan Report — `back-to-the-top-button` v2.3.0

- Generated: 2026-08-18 04:12:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `abd392171398a44fdad245f1a2413cfb3018b8070194f939477360d4db37daa8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `include/functions.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -66 +66 @@
+        // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<div class='output-messsage'> " . htmlentities($_GET['message']) . " </div>";
```

### ⚫ XSS — `include/functions.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -70 +70 @@
+        // FIX: esc_html( $_GET['error-message'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<div class='error-messsage'><b>Error:</b> " .  htmlentities($_GET['error-message']) . " </div>";
```

---

```
======================================
Round Summary

Target:          back-to-the-top-button
Version:         2.3.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
