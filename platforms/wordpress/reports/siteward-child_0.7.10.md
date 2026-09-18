# Vulnerability Scan Report — `siteward-child` v0.7.10

- Generated: 2026-09-18 00:15:11Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82798001113b5ef3396419dbb110cdf8f6e0d4cae8b81d3536fff0e7ce1a8a6f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🧭 sweep_review | 1 |

## Findings (candidates / confirmed)

### 🧭 BROKEN_ACCESS_CONTROL — `includes\class-omnis-child-endpoint.php:95` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST omnis/v1 /request -> handle_request`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST omnis/v1 /request reaches handle_request() with NO authorization guard, and that path touches dispatch() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          siteward-child
Version:         0.7.10
Finding:         broken_access_control via REST omnis/v1 /request -> handle_request
Status:          sweep_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
