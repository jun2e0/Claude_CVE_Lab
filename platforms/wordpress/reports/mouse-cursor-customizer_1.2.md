# Vulnerability Scan Report — `mouse-cursor-customizer` v1.2

- Generated: 2026-08-11 05:19:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `42a8bb428152323b22da3487a0bd984f04094a69ad8cedf8d15e31ddb4ef1a00`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `cursor-customizer.php:159` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in cursor_custom_sanitize_callback_set (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mouse-cursor-customizer
Version:         1.2
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
