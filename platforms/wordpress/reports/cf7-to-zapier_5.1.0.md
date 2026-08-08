# Vulnerability Scan Report — `cf7-to-zapier` v5.1.0

- Generated: 2026-08-08 05:09:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f6a46b049cfb331876f8c575cadb75d2edbb5b204d9a6dea7c21ff78e11a391`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `modules/cf7/class-module-cf7.php:519` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in get_data_from_contact_form (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cf7-to-zapier
Version:         5.1.0
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
