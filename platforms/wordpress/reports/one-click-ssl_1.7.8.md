# Vulnerability Scan Report — `one-click-ssl` v1.7.8

- Generated: 2026-07-27 02:41:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4317b1df18f0b1a835db8b79e430b7bf58e3da9034542d164bec8b5809f9612f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `ssl.php:798` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [interprocedural (param $redirecturl)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/ssl.php
+++ b/ssl.php
@@ -798 +798 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $redirecturl, home_url() ) )
 					wp_redirect($redirecturl, "301");
```

### ⚫ XSS — `ssl.php:793` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ssl.php
+++ b/ssl.php
@@ -793 +793 @@
+					// FIX: esc_html( $redirecturl )   /* or esc_attr / wp_kses_post depending on context */
 					document.location = "<?php echo esc_attr(stripslashes($redirecturl)); ?>";
```

---

```
======================================
Round Summary

Target:          one-click-ssl
Version:         1.7.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
