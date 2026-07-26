# Vulnerability Scan Report — `contact-form-7-mailchimp-extension` v0.9.81.08

- Generated: 2026-07-26 11:26:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0365a75b327d2ae90338ad885096b14d9e374542da3dee02cc10cdee4384200e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/ui/class-cmatic-modal.php:112` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ui/class-cmatic-modal.php
+++ b/includes/ui/class-cmatic-modal.php
@@ -112 +112 @@
+						// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 						echo $body;
```

---

```
======================================
Round Summary

Target:          contact-form-7-mailchimp-extension
Version:         0.9.81.08
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $body;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
