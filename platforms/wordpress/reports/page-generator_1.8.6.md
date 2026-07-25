# Vulnerability Scan Report — `page-generator` v1.8.6

- Generated: 2026-07-25 02:05:06Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `f82f30588630669df1fb1318e530251716f5e84aa006b0ab4303b12cfad7b25f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `_modules/dashboard/class-wpzincdashboardwidget.php:911` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_modules/dashboard/class-wpzincdashboardwidget.php
+++ b/_modules/dashboard/class-wpzincdashboardwidget.php
@@ -911 +911 @@
+				// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 				$handle = fopen( sanitize_text_field( wp_unslash( $_FILES['import']['tmp_name'] ) ), 'r' );
```

### ⚫ XSS — `_modules/dashboard/views/import-export.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_modules/dashboard/views/import-export.php
+++ b/_modules/dashboard/views/import-export.php
@@ -51 +51 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="post" method="post" action="<?php echo ( isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ); ?>" id="<?php echo esc_attr( $this->plugin->name ); ?>" enctype="multipart/form-data">
```

---

```
======================================
Round Summary

Target:          page-generator
Version:         1.8.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
