# Vulnerability Scan Report — `channel-io` v0.18

- Generated: 2026-09-02 06:09:54Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `975084a7e567efa8540f9f499353568074b6d307bb244799fd1e84df2965156f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `channel_io.php:181` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler channel_io_ajax_profile is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_channel_io_profile,wp_ajax_nopriv_channel_io_profile and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          channel-io
Version:         0.18
Finding:         broken_access_control via read-only
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
