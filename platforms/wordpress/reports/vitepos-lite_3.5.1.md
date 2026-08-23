# Vulnerability Scan Report — `vitepos-lite` v3.5.1

- Generated: 2026-08-23 06:05:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `59d850c0e72d4285bbbb9c37808ac0e0dd016588c81f925a90c9d4ad81e90d06`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `vitepos_lite/modules/class-pos-settings.php:544` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_product_image_gallery, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          vitepos-lite
Version:         3.5.1
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_post_meta( $product_id, '_product_image_gallery', $update_galleries ) || 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
