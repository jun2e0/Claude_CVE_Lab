# Vulnerability Scan Report — `debug-log-config-tool` v3.0.7

- Generated: 2026-07-25 01:39:42Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `9089574682a1175c346d1acaa682fad4ad103ff587863f294e535b95ba1f6ca1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `emergency-log-viewer.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emergency-log-viewer.php
+++ b/emergency-log-viewer.php
@@ -149 +149 @@
+  // FIX: esc_html( $selfUrl )   /* or esc_attr / wp_kses_post depending on context */
   <a href="<?php echo htmlspecialchars($selfUrl); ?>">Refresh</a>
```

### ⚫ XSS — `emergency-log-viewer.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/emergency-log-viewer.php
+++ b/emergency-log-viewer.php
@@ -150 +150 @@
+  // FIX: esc_html( $selfUrl )   /* or esc_attr / wp_kses_post depending on context */
   <a href="<?php echo htmlspecialchars($selfUrl); ?>?download=1">Download raw</a>
```

---

```
======================================
Round Summary

Target:          debug-log-config-tool
Version:         3.0.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
