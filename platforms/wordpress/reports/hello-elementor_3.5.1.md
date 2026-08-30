# Vulnerability Scan Report — `hello-elementor` v3.5.1

- Generated: 2026-08-28 06:45:56Z
- Target type: theme
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c166fdcb091a38897f4f3339f83645e9747234fbc961560027d5563e3efd6447`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `modules/admin-home/components/ajax-handler.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler install_elementor is [NO-GUARD | CRITICAL] with guard=wp_ajax_ehe_install_elementor and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hello-elementor
Version:         3.5.1
Finding:         broken_access_control via privilege / auth / code
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_install_plugin();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
