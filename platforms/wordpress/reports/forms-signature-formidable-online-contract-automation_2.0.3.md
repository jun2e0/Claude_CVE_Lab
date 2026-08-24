# Vulnerability Scan Report — `forms-signature-formidable-online-contract-automation` v2.0.3

- Generated: 2026-08-24 10:58:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7a3a7059b3ca13299744fc3ef45a65aca87fe04943aef25184c3089dc90c78d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `admin/esig-formidable-forms-admin.php:130` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in remove_ff_addform_button - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          forms-signature-formidable-online-contract-automation
Version:         2.0.3
Finding:         auth_bypass via secret compared with == not hash_equals
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ($document_type == 'normal' || $document_type == "stand_alone" || $esig_type 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
