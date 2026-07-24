# Vulnerability Scan Report — `flexible-checkout-fields` v4.1.39

- Generated: 2026-07-24 12:24:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7edb847e1f2c60a1bf26cebd2851a484ecf11945bcaf37b366571eb7b2d94917`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `classes/filed-validation.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/filed-validation.php
+++ b/classes/filed-validation.php
@@ -54 +54 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $custom_validations[ $field['validation'] ) + allowlist
 					call_user_func( $custom_validations[ $field['validation'] ]['callback'], $field['label'], sanitize_textarea_field( $_POST[ $field_key ] ), $field );
```

---

```
======================================
Round Summary

Target:          flexible-checkout-fields
Version:         4.1.39
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      call_user_func( $custom_validations[ $field['validation'] ]['callback'], $field[
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
