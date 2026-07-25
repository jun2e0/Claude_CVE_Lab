# Vulnerability Scan Report — `stockpack` v3.5.2

- Generated: 2026-07-25 12:20:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `01f23fc496003cedd0269d5950a73f6ad192ca10fecee0e48d327ca6f6ccc824`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/class-stockpackquery.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:terms-stockpack`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax terms() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          stockpack
Version:         3.5.2
Finding:         broken_access_control via authed-ajax:terms-stockpack
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_terms-stockpack -> terms()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
