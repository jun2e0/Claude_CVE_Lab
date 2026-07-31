# Vulnerability Scan Report — `resmushit-image-optimizer` v1.0.6

- Generated: 2026-07-31 06:50:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a7ecff9e2684286cb4c75cf2ba64c5037a2bc7ec61112d740b9648a5e3ab348a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `classes/Controller/AjaxController.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Controller/AjaxController.php
+++ b/classes/Controller/AjaxController.php
@@ -60 +60 @@
+  	// FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
   	echo esc_html(reSmushit::revert(sanitize_text_field((int)$_POST['data']['ID'])));
```

### ⚫ XSS — `classes/Controller/AjaxController.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Controller/AjaxController.php
+++ b/classes/Controller/AjaxController.php
@@ -102 +102 @@
+  		// FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
   		echo wp_kses_post(reSmushit::updateDisabledState(sanitize_text_field((int)$_POST['data']['id']), sanitize_text_field($_POST['data']['disabled'])));
```

---

```
======================================
Round Summary

Target:          resmushit-image-optimizer
Version:         1.0.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
