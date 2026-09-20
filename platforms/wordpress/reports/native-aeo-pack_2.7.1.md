# Vulnerability Scan Report — `native-aeo-pack` v2.7.1

- Generated: 2026-09-20 03:20:04Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4076a47d20d03aa62782d9fb91121b67787fc6f98ced23fafe3721cec646418`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `includes/class-frontend-llms.php:228` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in client_has_current_copy (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          native-aeo-pack
Version:         2.7.1
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
