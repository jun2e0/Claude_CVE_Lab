# Vulnerability Scan Report — `cf7-phone-mask-field` v1.4.2

- Generated: 2026-08-12 01:57:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b7d632dbd6262ec0136667b7b1ae142615ccf384734d0fd6b20ed63ffba67596`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `cf7-phone-mask-field.php:245` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from SLASHED-REQUEST in wpcf7mf_mask_validation_filter - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cf7-phone-mask-field
Version:         1.4.2
Finding:         auth_bypass via secret compared with != not hash_equals
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ( $code_units_mask != $code_units_value ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
