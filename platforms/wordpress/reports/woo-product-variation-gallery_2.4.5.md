# Vulnerability Scan Report — `woo-product-variation-gallery` v2.4.5

- Generated: 2026-09-16 09:43:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d44bbcf3596f84ad579a091ba5ab9c6bc77d21477ca6696b20634cae745549c0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `app/Controllers/Review.php:73` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler rtwpvg_spare_me is [ANY-LOGGED-IN? | CRITICAL] with guard=rtwpvg_notice_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-product-variation-gallery
Version:         2.4.5
Finding:         broken_access_control via fixed option / meta write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'rtwpvg_spare_me', '1' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
