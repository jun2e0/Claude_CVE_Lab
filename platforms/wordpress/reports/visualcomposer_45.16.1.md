# Vulnerability Scan Report — `visualcomposer` v45.16.1

- Generated: 2026-07-26 03:05:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82c67c46d6a8a3f3afb0cd30273b1577eb162a4b9f198758e952b1881dc40d0a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `visualcomposer/Modules/System/Ajax/Controller.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/visualcomposer/Modules/System/Ajax/Controller.php
+++ b/visualcomposer/Modules/System/Ajax/Controller.php
@@ -192 +192 @@
+                // FIX: use an allowlist; validate_file($zip) and restrict to a known base dir
                 $zip = file_get_contents('php://input');
```

### ⚫ XSS — `visualcomposer/Helpers/Views.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/visualcomposer/Helpers/Views.php
+++ b/visualcomposer/Helpers/Views.php
@@ -177 +177 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="hidden" name="_wp_http_referer" value="' . esc_attr(wp_unslash($_SERVER['REQUEST_URI']))
```

---

```
======================================
Round Summary

Target:          visualcomposer
Version:         45.16.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
