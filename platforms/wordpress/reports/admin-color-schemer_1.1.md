# Vulnerability Scan Report — `admin-color-schemer` v1.1

- Generated: 2026-08-05 10:24:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `50a4ea01a4c19a0213a14090d66a47f82a5e92c63ba56a4adb6296b8cefb246f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/phpsass/compile-apache.php:39` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches print with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/lib/phpsass/compile-apache.php
+++ b/lib/phpsass/compile-apache.php
@@ -39 +39 @@
+	// FIX: esc_html( $parser )   /* or esc_attr / wp_kses_post depending on context */
 	print "\n\n" . $parser->toCss($file);
```

---

```
======================================
Round Summary

Target:          admin-color-schemer
Version:         1.1
Finding:         xss via print
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      print "\n\n" . $parser->toCss($file);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
