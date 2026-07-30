# Vulnerability Scan Report — `cloudsecure-wp-security` v1.4.12

- Generated: 2026-07-30 10:25:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0c6748650d383a8834285d84d010361a2c93c9bcd22d67e190c1e91c4e1e8a30`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `modules/waf-engine.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/waf-engine.php
+++ b/modules/waf-engine.php
@@ -37 +37 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			$this->request_body = (string) file_get_contents( 'php://input' );
```

### ⚫ XSS — `modules/two-factor-authentication.php:267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/two-factor-authentication.php
+++ b/modules/two-factor-authentication.php
@@ -267 +267 @@
+						// FIX: esc_html( $_REQUEST['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo esc_attr( wp_validate_redirect( wp_unslash( $_REQUEST['redirect_to'] ?? '' ), admin_url() ) ); ?>"/>
```

---

```
======================================
Round Summary

Target:          cloudsecure-wp-security
Version:         1.4.12
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
