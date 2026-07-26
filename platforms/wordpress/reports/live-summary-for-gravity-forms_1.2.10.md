# Vulnerability Scan Report — `live-summary-for-gravity-forms` v1.2.10

- Generated: 2026-07-26 13:15:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `28fcb930e66a2b18d00186c2b2e435dd8859e5f7e554f45ac2e514f10fb4a20f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `retrieve-summary-fields.php:350` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/retrieve-summary-fields.php
+++ b/retrieve-summary-fields.php
@@ -350 +350 @@
+// FIX: esc_html( $formatted_value )   /* or esc_attr / wp_kses_post depending on context */
 echo html_entity_decode($formatted_value);
```

---

```
======================================
Round Summary

Target:          live-summary-for-gravity-forms
Version:         1.2.10
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo html_entity_decode($formatted_value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
