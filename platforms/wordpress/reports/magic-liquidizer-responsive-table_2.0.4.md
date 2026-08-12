# Vulnerability Scan Report — `magic-liquidizer-responsive-table` v2.0.4

- Generated: 2026-08-12 08:26:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `579fc9310e41aa5b3ca349c9698d5ec75afdd83cc7b3afcf085f7fa1e86085ae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `magic-liquidizer-responsive-table.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/magic-liquidizer-responsive-table.php
+++ b/magic-liquidizer-responsive-table.php
@@ -71 +71 @@
-		<form method="post" action="<?php echo esc_attr($_SERVER["REQUEST_URI"]); ?>">	
+		// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
+		<form method="post" action="<?php echo esc_attr($_SERVER["REQUEST_URI"]); ?>">
```

### ⚫ XSS — `magic-liquidizer-responsive-table.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/magic-liquidizer-responsive-table.php
+++ b/magic-liquidizer-responsive-table.php
@@ -310 +310 @@
+			// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<form method="post" action="'. esc_attr($_SERVER["REQUEST_URI"]) .'">';
```

---

```
======================================
Round Summary

Target:          magic-liquidizer-responsive-table
Version:         2.0.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
