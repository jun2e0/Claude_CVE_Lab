# Vulnerability Scan Report — `3d-viewer` v1.9.2

- Generated: 2026-09-01 04:58:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5370a42862f514e7b86d139ea0bafafe43c41a7ddadc963390b72eb8d7d4163`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `inc/Base/PostTypeModelViewer.php:73` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_bp3d_is_gutenberg, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          3d-viewer
Version:         1.9.2
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_post_meta($id, '_bp3d_is_gutenberg', $legacy_meta);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
