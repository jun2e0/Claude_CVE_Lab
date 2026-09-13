# Vulnerability Scan Report — `minimal-coming-soon-maintenance-mode` v2.45

- Generated: 2026-09-13 08:05:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5beb18c3d30ea534e30e7df84b3a8d93dafa2d024c68ec7b14dc143f6bc03144`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ BROKEN_ACCESS_CONTROL — `framework/admin/settings.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:csmm_dismiss_pointer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax csmm_dismiss_pointer_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          minimal-coming-soon-maintenance-mode
Version:         2.45
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
