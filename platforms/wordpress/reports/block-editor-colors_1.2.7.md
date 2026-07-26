# Vulnerability Scan Report — `block-editor-colors` v1.2.7

- Generated: 2026-07-26 11:09:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `59aeaa590951ce9e8699dd241b0b19185775efc78cebef79de003466c0e6b8d4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/CustomColorsService.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bec_update_color_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_color_order() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          block-editor-colors
Version:         1.2.7
Finding:         broken_access_control via authed-ajax:bec_update_color_order
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_bec_update_color_order -> update_color_order()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
