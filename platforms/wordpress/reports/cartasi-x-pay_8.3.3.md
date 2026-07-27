# Vulnerability Scan Report — `cartasi-x-pay` v8.3.3

- Generated: 2026-07-27 06:56:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9ac8934b3a383e7b48a9d86d897f6da4380deda9284f7ccc1f97fb8d137d53a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `src/classes/Nexi/WC_Gateway_Apple_Pay.php:157` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/src/classes/Nexi/WC_Gateway_Apple_Pay.php
+++ b/src/classes/Nexi/WC_Gateway_Apple_Pay.php
@@ -157 +157 @@
+            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
             $response = wp_remote_request($validationUrl, $parsedArgs);
```

## Cross-verified false positives

### ⚫ XSS — `src/classes/Nexi/WC_Gateway_NPG_Cards_Redirect.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/classes/Nexi/WC_Gateway_NPG_Cards_Redirect.php
+++ b/src/classes/Nexi/WC_Gateway_NPG_Cards_Redirect.php
@@ -133 +133 @@
+                            // FIX: esc_html( $installmentsNumber )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="<?php echo esc_attr($installmentsNumber); ?>"><?php echo esc_html($installmentsNumber); ?></option>
```

---

```
======================================
Round Summary

Target:          cartasi-x-pay
Version:         8.3.3
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_request($validationUrl, $parsedArgs);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
