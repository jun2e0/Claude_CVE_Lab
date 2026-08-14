# Vulnerability Scan Report — `genesis-simple-hooks` v2.3.2

- Generated: 2026-08-14 04:56:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6b0ef6b45924b162d1e02812e2c1ce46fe197cbd034d5e4a6e32812ed6423174`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 RCE — `includes/class-genesis-simple-hooks.php:199` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `eval / dynamic code`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: eval / dynamic code (CRITICAL) reached from STORED(2nd-order) in execute_hook - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          genesis-simple-hooks
Version:         2.3.2
Finding:         rce via eval / dynamic code
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      eval( "?>$value " );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
