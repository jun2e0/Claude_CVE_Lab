# Vulnerability Scan Report — `infixs-correios-automatico` v1.7.9

- Generated: 2026-07-26 11:30:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0dfd43c33e4f0f9fac168b8ff174dc959a12eb188240315e6119af5686b6f698`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Core/Admin/Admin.php:139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/src/Core/Admin/Admin.php
+++ b/src/Core/Admin/Admin.php
@@ -139 +139 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		return isset( $_GET['page'], $_GET['path'] ) && 'infixs-correios-automatico' === $_GET['page'] && '/print' === $_GET['path'];
```

## Cross-verified false positives

### ⚫ XSS — `templates/infixs-tracking-view.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/infixs-tracking-view.php
+++ b/templates/infixs-tracking-view.php
@@ -21 +21 @@
+		// FIX: esc_html( $_GET['code'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" id="search_tracking_code" name="code" value="<?php echo esc_attr( $_GET['code'] ?? '' ); ?>"
```

---

```
======================================
Round Summary

Target:          infixs-correios-automatico
Version:         1.7.9
Finding:         xss via print
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      return isset( $_GET['page'], $_GET['path'] ) && 'infixs-correios-automatico' ===
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
