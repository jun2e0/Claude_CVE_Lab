# Vulnerability Scan Report — `multifile-upload-field-for-contact-form-7` v1.0.1

- Generated: 2026-08-06 00:26:52Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `67d503c855fbd4f403de11ff113811f94982fce7b1eacdbef488bc2d44c087fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `multifile-for-contact-form-7.php:97` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wpcf7_multifile_validation_filter (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          multifile-upload-field-for-contact-form-7
Version:         1.0.1
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
