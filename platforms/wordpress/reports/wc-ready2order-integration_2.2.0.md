# Vulnerability Scan Report — `wc-ready2order-integration` v2.2.0

- Generated: 2026-09-12 11:30:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a7fa81ec32a6ea445ee9016e98bbd783a07a8195ebc7f2656e0aed5527499888`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `wc-ready2order-integration.php:488` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_refresh is [ANY-LOGGED-IN? | MED+SENSITIVE] with guard=ajax-wr2o-admin and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wc-ready2order-integration
Version:         2.2.0
Finding:         broken_access_control via fixed option / meta write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option('ready2order_valid_to', $response_body->valid_to);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
