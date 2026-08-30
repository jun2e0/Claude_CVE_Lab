# Vulnerability Scan Report — `devvn-local-store` v1.1.0

- Generated: 2026-08-28 13:27:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e941bc839cea59fa821d3686f3a331c84bc8345a2bd50e16b2a0fbc1eb88e144`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `devvn-local-store.php:117` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dvls_load_localstores`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler dvls_load_localstores_func() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `devvn-local-store.php:120` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dvls_loadlastest_store`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler dvls_loadlastest_store_func() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          devvn-local-store
Version:         1.1.0
Finding:         broken_access_control via unauth-ajax:dvls_load_localstores
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      dvls_load_localstores -> dvls_load_localstores_func()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
