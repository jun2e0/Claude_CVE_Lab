# Vulnerability Scan Report — `ipages-flipbook` v1.5.5

- Generated: 2026-08-04 06:27:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `96f7fed686fb87da14e5185b3fb6f6283b46bfb0d57bf878b4416d2743a3545b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/plugin.php:582` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/plugin.php
+++ b/includes/plugin.php
@@ -582 +582 @@
+				// FIX: strip CR/LF and sanitize before header( $url )
 				header('Refresh:0; url="' . $url . '"', true, 303);
```

## Cross-verified false positives

### ⚫ XSS — `includes/page-items.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/page-items.php
+++ b/includes/page-items.php
@@ -21 +21 @@
+			// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo sanitize_key(filter_var($_REQUEST['page'], FILTER_DEFAULT)) ?>">
```

---

```
======================================
Round Summary

Target:          ipages-flipbook
Version:         1.5.5
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      header('Refresh:0; url="' . $url . '"', true, 303);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
