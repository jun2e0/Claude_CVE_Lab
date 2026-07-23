# Vulnerability Scan Report — `soumettre-fr` v2.2.0

- Generated: 2026-07-23 08:10:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `987f16d37ae2884b0c11e02cc1bddc88d1482392c1c1ad430400377f64782057`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `admin/class-soumettre-admin.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-soumettre-admin.php
+++ b/admin/class-soumettre-admin.php
@@ -270 +270 @@
+        // FIX: esc_html( $_GET['soumettre_notice_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="notice is-dismissible notice-<?php echo esc_attr( $_GET['soumettre_notice_status'] ); ?> soumettre-notice">
```

### ⚫ XSS — `admin/class-soumettre-admin.php:271` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-soumettre-admin.php
+++ b/admin/class-soumettre-admin.php
@@ -271 +271 @@
+            // FIX: esc_html( $_GET['soumettre_notice_message'] )   /* or esc_attr / wp_kses_post depending on context */
             <p><?php echo esc_html( $_GET['soumettre_notice_message'] ); ?></p>
```

---

```
======================================
Round Summary

Target:          soumettre-fr
Version:         2.2.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
