# Vulnerability Scan Report — `simple-student-result` v1.8.9

- Generated: 2026-08-18 05:32:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8417e6fea5afcf87a27d0938040e84925fef074425bec0d80ad29fa03d61592f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `menus.php:106` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:function1`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'function1' -> function1() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-student-result
Version:         1.8.9
Finding:         broken_access_control via unauth-ajax:function1
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      function1 -> function1()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
