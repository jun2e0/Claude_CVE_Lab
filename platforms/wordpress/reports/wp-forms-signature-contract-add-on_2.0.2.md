# Vulnerability Scan Report — `wp-forms-signature-contract-add-on` v2.0.2

- Generated: 2026-08-18 00:47:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6e7b3075f9e81909c87795357dbe59a75f9f1ce649e5d169591f669ebe2b4cda`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `admin/esig-wpform-admin.php:103` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in remove_wp_addform_button - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-forms-signature-contract-add-on
Version:         2.0.2
Finding:         auth_bypass via secret compared with == not hash_equals
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ($document_type == 'normal' || $document_type == "stand_alone" || $esig_type 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
